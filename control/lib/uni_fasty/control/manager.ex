defmodule UniFasty.Control.Manager do
  @moduledoc """
  固定スロットの観測と起動を行う P2 の照合プロセス。
  書き手の排他は固定ランチャーに委ね、プロセスの寿命は systemd が所有する。
  """
  use GenServer

  alias UniFasty.Control.Fixtures
  alias __MODULE__.Systemd

  @window_ms 60_000
  @max_attempts 5
  @shared_spacing_ms 4_000
  @state_limit 32_768
  @audit_limit 8_388_608
  @start_id ~r/\A[0-9a-f]{32}\z/
  @prefix ~r/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\z/

  def start_link(options), do: GenServer.start_link(__MODULE__, options)

  @impl true
  def init(options) do
    root = Keyword.fetch!(options, :root)
    count = Keyword.fetch!(options, :count)
    prefix = Keyword.fetch!(options, :prefix)

    with true <- is_binary(root) and Path.type(root) == :absolute,
         true <- is_integer(count) and count in 1..32,
         true <- is_binary(prefix) and Regex.match?(@prefix, prefix),
         :ok <- private_directory(root) do
      workers =
        for slot <- 0..(count - 1) do
          %{slot: slot, unit: "#{prefix}@#{slot}.service", path: Path.join(root, "#{slot}")}
        end

      command =
        Keyword.get_lazy(options, :command, fn ->
          Systemd.command(Keyword.get(options, :system, false))
        end)

      send(self(), :reconcile)

      {:ok,
       %{
         root: root,
         workers: workers,
         command: command,
         interval: Keyword.get(options, :interval, 1_000)
       }}
    else
      _ -> {:stop, :invalid_manager_configuration}
    end
  end

  @impl true
  def handle_info(:reconcile, manager) do
    now = System.os_time(:millisecond)
    {status, workers} = reconcile(manager, now)

    _ =
      write_json(Path.join(manager.root, "status.json"), %{
        version: 1,
        updated_at_ms: now,
        status: status,
        workers:
          Enum.map(
            workers,
            &Map.take(&1, [:slot, :unit, :start_id, :state, :pid, :attempts_in_window])
          )
      })

    Process.send_after(self(), :reconcile, manager.interval)
    {:noreply, manager}
  end

  def handle_info({port, {kind, _value}}, manager)
      when is_port(port) and kind in [:data, :exit_status],
      do: {:noreply, manager}

  defp reconcile(manager, now) do
    units = Enum.map(manager.workers, & &1.unit)

    case manager.command.({:show, units}) do
      {:ok, observed} ->
        workers = Enum.map(manager.workers, &observe(&1, Map.get(observed, &1.unit), now))
        reconcile_known(manager, workers, now)

      {:error, _} ->
        {:unit_state_unavailable, Enum.map(manager.workers, &observe(&1, nil, now))}
    end
  end

  defp observe(worker, observed, now) do
    with {:ok, start_id} <- read_current(worker.path),
         {:ok, attempts} <- read_attempts(worker.path, now),
         %{state: state, pid: pid} <- observed,
         false <- state in [:starting, :running, :stopping] and is_nil(start_id) do
      state = worker_state(state, attempts, now)

      Map.merge(worker, %{
        start_id: start_id,
        state: state,
        pid: pid,
        attempts: attempts,
        attempts_in_window: length(attempts),
        recovery_valid: true
      })
    else
      _ ->
        Map.merge(worker, %{
          start_id: nil,
          state: :unknown,
          pid: 0,
          attempts: [],
          attempts_in_window: 0,
          recovery_valid: false
        })
    end
  end

  defp worker_state(:down, attempts, now) do
    cond do
      length(attempts) >= @max_attempts -> :isolated
      attempts != [] and now < hd(attempts)["retry_at_ms"] -> :backoff
      true -> :down
    end
  end

  defp worker_state(state, _attempts, _now), do: state

  defp reconcile_known(manager, workers, now) do
    if Enum.any?(workers, &(!&1.recovery_valid)) do
      {:recovery_state_invalid, workers}
    else
      shared =
        Enum.count(workers, &is_binary(&1.start_id)) > 1 and
          Enum.all?(workers, &(&1.state in [:down, :backoff, :isolated]))

      recent_start =
        Enum.any?(workers, fn worker ->
          case worker.attempts do
            [%{"at_ms" => at} | _] -> now - at < @shared_spacing_ms
            [] -> false
          end
        end)

      active_start = Enum.any?(workers, &(&1.state in [:starting, :stopping]))
      ready = Enum.find(workers, &(&1.state == :down))

      cond do
        active_start or is_nil(ready) -> {if(shared, do: :shared_failure, else: :ok), workers}
        shared and recent_start -> {:shared_failure, workers}
        true -> start_one(manager, workers, ready, now, shared)
      end
    end
  end

  defp start_one(manager, workers, ready, now, shared) do
    start_id = random_id()
    delay = min(30_000, 1_000 * Integer.pow(2, length(ready.attempts)))
    jitter = :rand.uniform(div(delay, 4))
    attempt = %{"at_ms" => now, "retry_at_ms" => now + delay + jitter}
    attempts = [attempt | ready.attempts]

    event = %{
      version: 1,
      at_ms: now,
      operation: "start_worker",
      outcome: "intent",
      unit: ready.unit,
      slot: ready.slot,
      previous_start_id: ready.start_id,
      start_id: start_id
    }

    with :ok <- append_audit(manager.root, event),
         :ok <- prepare_start(ready.path, start_id, attempts) do
      result = manager.command.({:start, ready.unit})

      updated =
        Enum.map(workers, fn worker ->
          if worker.slot == ready.slot do
            %{worker | start_id: start_id, state: :starting, attempts_in_window: length(attempts)}
          else
            worker
          end
        end)

      outcome = if result == :ok, do: "queued", else: "unknown"

      case append_audit(manager.root, %{
             event
             | at_ms: System.os_time(:millisecond),
               outcome: outcome
           }) do
        :ok when result != :ok -> {:start_result_unknown, updated}
        :ok when shared -> {:shared_failure, updated}
        :ok -> {:ok, updated}
        {:error, :audit_unavailable} -> {:audit_unavailable, updated}
      end
    else
      {:error, reason} -> {reason, workers}
    end
  end

  defp read_current(slot) do
    with :ok <- private_directory(slot),
         {:ok, %{"start_id" => start_id} = current} <-
           read_json(Path.join(slot, "current.json"), 128),
         true <- map_size(current) == 1 and valid_start_id?(start_id) do
      case private_directory(Path.join(slot, start_id)) do
        :ok -> {:ok, start_id}
        _ -> {:error, :invalid_current}
      end
    else
      {:error, :enoent} -> {:ok, nil}
      _ -> {:error, :invalid_current}
    end
  end

  defp read_attempts(slot, now) do
    with :ok <- private_directory(slot),
         {:ok, %{"version" => 1, "attempts" => attempts}} <-
           read_json(Path.join(slot, "attempts.json"), @state_limit) do
      if is_list(attempts) and length(attempts) <= @max_attempts and
           Enum.all?(attempts, &valid_attempt?/1) do
        {:ok, Enum.filter(attempts, &(now - &1["at_ms"] < @window_ms))}
      else
        {:error, :invalid_attempts}
      end
    else
      {:error, :enoent} -> {:ok, []}
      _ -> {:error, :invalid_attempts}
    end
  end

  defp valid_attempt?(%{"at_ms" => at, "retry_at_ms" => retry_at})
       when is_integer(at) and is_integer(retry_at),
       do: at >= 0 and retry_at in (at + 1_000)..(at + 40_000)

  defp valid_attempt?(_), do: false

  defp valid_start_id?(value), do: is_binary(value) and Regex.match?(@start_id, value)

  defp prepare_start(slot, start_id, attempts) do
    start = Path.join(slot, start_id)

    with :ok <- ensure_directory(slot),
         :ok <- File.mkdir(start),
         :ok <- File.chmod(start, 0o700),
         :ok <- write_json(Path.join(slot, "attempts.json"), %{version: 1, attempts: attempts}),
         :ok <- write_json(Path.join(slot, "current.json"), %{start_id: start_id}),
         :ok <- sync_directory(Path.dirname(slot)) do
      :ok
    else
      _ -> {:error, :storage_unavailable}
    end
  end

  defp ensure_directory(path) do
    case File.mkdir(path) do
      :ok -> File.chmod(path, 0o700)
      {:error, :eexist} -> private_directory(path)
      error -> error
    end
  end

  defp private_directory(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :directory, mode: mode}} ->
        if match?({:win32, _}, :os.type()) or Bitwise.band(mode, 0o777) == 0o700,
          do: :ok,
          else: {:error, :invalid_permissions}

      {:ok, _} ->
        {:error, :invalid_directory}

      error ->
        error
    end
  end

  defp read_json(path, limit) do
    with {:ok, %File.Stat{type: :regular, size: size}} when size <= limit <- File.lstat(path),
         {:ok, input} when byte_size(input) <= limit <- File.read(path) do
      try do
        {:ok, Fixtures.decode!(input)}
      rescue
        ArgumentError -> {:error, :invalid_json}
        ErlangError -> {:error, :invalid_json}
      end
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_file}
    end
  end

  defp write_json(path, data) do
    temp = path <> "." <> random_id() <> ".tmp"

    case :file.open(temp, [:raw, :binary, :write, :exclusive]) do
      {:ok, file} ->
        result =
          try do
            with :ok <- File.chmod(temp, 0o600),
                 :ok <- :file.write(file, JSON.encode!(data)),
                 :ok <- :file.sync(file),
                 :ok <- :file.close(file),
                 :ok <- File.rename(temp, path) do
              sync_directory(Path.dirname(path))
            end
          after
            :file.close(file)
            File.rm(temp)
          end

        result

      error ->
        error
    end
  end

  defp append_audit(root, event) do
    path = Path.join(root, "audit.jsonl")
    entry = [JSON.encode!(event), "\n"]

    with :ok <- audit_capacity(path, IO.iodata_length(entry)),
         {:ok, file} <- :file.open(path, [:raw, :binary, :append]) do
      try do
        with :ok <- File.chmod(path, 0o600),
             :ok <- :file.write(file, entry),
             :ok <- :file.sync(file),
             :ok <- sync_directory(root) do
          :ok
        else
          _ -> {:error, :audit_unavailable}
        end
      after
        :file.close(file)
      end
    else
      _ -> {:error, :audit_unavailable}
    end
  end

  defp audit_capacity(path, bytes) do
    case File.lstat(path) do
      {:error, :enoent} ->
        :ok

      {:ok, %File.Stat{type: :regular, links: 1, size: 0}} ->
        :ok

      {:ok, %File.Stat{type: :regular, links: 1, size: size}} when size + bytes <= @audit_limit ->
        with {:ok, file} <- :file.open(path, [:raw, :binary, :read]) do
          try do
            case :file.pread(file, size - 1, 1) do
              {:ok, "\n"} -> :ok
              _ -> {:error, :audit_unavailable}
            end
          after
            :file.close(file)
          end
        end

      _ ->
        {:error, :audit_unavailable}
    end
  end

  defp sync_directory(path) do
    case :os.type() do
      {:win32, _} ->
        :ok

      {:unix, _} ->
        with {:ok, file} <- :file.open(path, [:raw, :read, :directory]) do
          try do
            :file.sync(file)
          after
            :file.close(file)
          end
        end
    end
  end

  defp random_id, do: Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)
end

defmodule UniFasty.Control.Manager.Systemd do
  @moduledoc false

  @properties "--property=Id,LoadState,ActiveState,SubState,Restart,MainPID,Job"
  @output_limit 32_768
  @timeout 2_000

  def command(system) do
    options = [if(system, do: "--system", else: "--user"), "--no-pager", "--no-ask-password"]

    fn
      {:show, units} ->
        with {:ok, output} <- run(options ++ ["--all", @properties, "show", "--" | units]),
             do: parse(output, units)

      {:start, unit} ->
        case run(options ++ ["--no-block", "--job-mode=fail", "start", "--", unit]) do
          {:ok, _} -> :ok
          error -> error
        end
    end
  end

  def parse(output, units) do
    blocks = String.split(output, ~r/\r?\n\r?\n/, trim: true)

    parsed =
      Enum.reduce_while(blocks, %{}, fn block, result ->
        with {:ok, properties} <- properties(block),
             {:ok, name, observed} <- unit(properties),
             false <- Map.has_key?(result, name) do
          {:cont, Map.put(result, name, observed)}
        else
          _ -> {:halt, :invalid}
        end
      end)

    if is_map(parsed) and Enum.sort(Map.keys(parsed)) == Enum.sort(units),
      do: {:ok, parsed},
      else: {:error, :missing_unit_capability}
  end

  defp properties(block) do
    block
    |> String.split(~r/\r?\n/, trim: true)
    |> Enum.reduce_while({:ok, %{}}, fn line, {:ok, attributes} ->
      case String.split(line, "=", parts: 2) do
        [key, value] ->
          if Map.has_key?(attributes, key),
            do: {:halt, {:error, :duplicate_property}},
            else: {:cont, {:ok, Map.put(attributes, key, value)}}

        _ ->
          {:halt, {:error, :invalid_property}}
      end
    end)
  end

  defp unit(%{
         "Id" => name,
         "LoadState" => "loaded",
         "Restart" => "no",
         "ActiveState" => active,
         "SubState" => sub,
         "MainPID" => main_pid,
         "Job" => job
       }) do
    with {pid, ""} when pid >= 0 <- Integer.parse(main_pid),
         state when not is_nil(state) <- state(active, sub, pid, job) do
      {:ok, name, %{state: state, pid: pid}}
    end
  end

  defp unit(_), do: {:error, :missing_unit_capability}

  defp state("deactivating", _sub, _pid, _job), do: :stopping
  defp state("activating", _sub, _pid, _job), do: :starting
  defp state("active", "running", pid, ""), do: if(pid > 0, do: :running)
  defp state("inactive", "dead", 0, ""), do: :down
  defp state("failed", "failed", 0, ""), do: :down

  defp state(_active, _sub, _pid, job),
    do: if(Regex.match?(~r/\A[1-9][0-9]*\z/, job), do: :starting)

  defp run(args) do
    port =
      Port.open({:spawn_executable, "/usr/bin/systemctl"}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: args,
        env: [{~c"LC_ALL", ~c"C"}, {~c"SYSTEMD_COLORS", ~c"0"}]
      ])

    deadline = System.monotonic_time(:millisecond) + @timeout
    collect(port, deadline, "")
  rescue
    ArgumentError -> {:error, :systemctl_unavailable}
    ErlangError -> {:error, :systemctl_unavailable}
  end

  defp collect(port, deadline, output) do
    timeout = max(0, deadline - System.monotonic_time(:millisecond))

    receive do
      {^port, {:data, chunk}}
      when timeout > 0 and byte_size(chunk) + byte_size(output) <= @output_limit ->
        collect(port, deadline, output <> chunk)

      {^port, {:data, _}} ->
        close(port, :systemctl_output_limit)

      {^port, {:exit_status, 0}} ->
        {:ok, output}

      {^port, {:exit_status, _}} ->
        {:error, :systemctl_failed}
    after
      timeout -> close(port, :systemctl_timeout)
    end
  end

  defp close(port, reason) do
    if Port.info(port), do: Port.close(port)
    {:error, reason}
  end
end
