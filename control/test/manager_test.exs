defmodule UniFasty.Control.ManagerTest do
  use ExUnit.Case, async: true

  alias UniFasty.Control.Manager
  alias UniFasty.Control.Manager.Systemd

  @unit "unifasty-test@0.service"
  @start_id String.duplicate("a", 32)

  setup do
    root = Path.join(System.tmp_dir!(), "unifasty-manager-#{System.unique_integer([:positive])}")
    File.mkdir!(root)
    File.chmod!(root, 0o700)
    on_exit(fn -> File.rm_rf!(root) end)
    %{root: root}
  end

  test "an inactive worker gets a fresh durable start ID and an intent before submission", %{
    root: root
  } do
    current(root, @start_id)
    owner = self()

    command = fn
      {:show, [@unit]} ->
        {:ok, %{@unit => %{state: :down, pid: 0}}}

      {:start, @unit} ->
        [intent] = audit(root)
        new_id = json(Path.join([root, "0", "current.json"]))["start_id"]
        send(owner, {:start, intent, new_id})
        :ok
    end

    manager(root, command)
    assert_receive {:start, intent, start_id}
    assert intent["previous_start_id"] == @start_id
    assert intent["start_id"] == start_id and start_id != @start_id
    assert intent["outcome"] == "intent"
    assert Regex.match?(~r/\A[0-9a-f]{32}\z/, start_id)
    assert File.dir?(Path.join([root, "0", start_id]))
    assert File.dir?(Path.join([root, "0", @start_id]))
    assert [%{"outcome" => "intent"}, %{"outcome" => "queued"}] = audit(root)
    assert %{"workers" => [%{"state" => "starting", "start_id" => ^start_id}]} = status(root)
  end

  test "a restarted manager adopts the active unit without another start or pointer change", %{
    root: root
  } do
    current(root, @start_id)
    command = fn {:show, [@unit]} -> {:ok, %{@unit => %{state: :running, pid: 741}}} end

    first = manager(root, command)
    :ok = GenServer.stop(first)
    manager(root, command)

    assert %{"workers" => [%{"state" => "running", "start_id" => @start_id, "pid" => 741}]} =
             status(root)

    refute File.exists?(Path.join(root, "audit.jsonl"))
  end

  test "audit failure prevents changing the pointer or submitting start", %{root: root} do
    current(root, @start_id)
    File.mkdir!(Path.join(root, "audit.jsonl"))
    manager(root, fn {:show, [@unit]} -> {:ok, %{@unit => %{state: :down, pid: 0}}} end)

    assert %{"status" => "audit_unavailable"} = status(root)
    assert %{"start_id" => @start_id} = json(Path.join([root, "0", "current.json"]))
    refute File.exists?(Path.join([root, "0", "attempts.json"]))
  end

  test "a partial audit record freezes further starts", %{root: root} do
    File.write!(Path.join(root, "audit.jsonl"), "{")
    manager(root, fn {:show, [@unit]} -> {:ok, %{@unit => %{state: :down, pid: 0}}} end)

    assert %{"status" => "audit_unavailable"} = status(root)
    refute File.exists?(Path.join(root, "0"))
  end

  test "a missing known start directory freezes recovery", %{root: root} do
    current(root, @start_id)
    File.rmdir!(Path.join([root, "0", @start_id]))
    manager(root, fn {:show, [@unit]} -> {:ok, %{@unit => %{state: :down, pid: 0}}} end)

    assert %{"status" => "recovery_state_invalid"} = status(root)
    assert %{"start_id" => @start_id} = json(Path.join([root, "0", "current.json"]))
  end

  test "the rolling restart budget survives a new manager", %{root: root} do
    current(root, @start_id)
    now = System.os_time(:millisecond)

    attempts =
      Enum.map(1..5, fn offset -> %{at_ms: now - offset, retry_at_ms: now + 1_000} end)

    File.write!(
      Path.join([root, "0", "attempts.json"]),
      JSON.encode!(%{version: 1, attempts: attempts})
    )

    command = fn {:show, [@unit]} -> {:ok, %{@unit => %{state: :down, pid: 0}}} end
    first = manager(root, command)
    :ok = GenServer.stop(first)
    manager(root, command)

    assert %{"workers" => [%{"state" => "isolated", "attempts_in_window" => 5}]} = status(root)
    refute File.exists?(Path.join(root, "audit.jsonl"))
  end

  test "unknown controller state freezes writes", %{root: root} do
    manager(root, fn {:show, [@unit]} -> {:error, :systemctl_timeout} end)

    assert %{"status" => "unit_state_unavailable", "workers" => [%{"state" => "unknown"}]} =
             status(root)

    refute File.exists?(Path.join(root, "0"))
  end

  test "a common outage permits only a spaced recovery attempt", %{root: root} do
    current(root, @start_id, "0")
    current(root, @start_id, "1")
    second = "unifasty-test@1.service"
    observed = Map.new([@unit, second], &{&1, %{state: :down, pid: 0}})
    owner = self()

    command = fn
      {:show, [@unit, ^second]} ->
        {:ok, observed}

      {:start, unit} ->
        send(owner, {:started, unit})
        :ok
    end

    manager = manager(root, command, 2)
    assert_receive {:started, @unit}
    assert %{"status" => "shared_failure"} = status(root)
    send(manager, :reconcile)
    :sys.get_state(manager)
    refute_received {:started, _}
    assert %{"workers" => [%{"state" => "backoff"}, %{"state" => "down"}]} = status(root)
  end

  test "systemd properties require an exact unit and the single restart owner" do
    output = """
    Id=#{@unit}
    LoadState=loaded
    ActiveState=inactive
    SubState=dead
    Restart=no
    MainPID=0
    Job=
    """

    assert {:ok, %{@unit => %{state: :down, pid: 0}}} = Systemd.parse(output, [@unit])

    assert {:ok, %{@unit => %{state: :starting, pid: 0}}} =
             Systemd.parse(String.replace(output, "Job=", "Job=123"), [@unit])

    assert {:error, :missing_unit_capability} =
             Systemd.parse(String.replace(output, "Restart=no", "Restart=on-failure"), [@unit])

    assert {:error, :missing_unit_capability} = Systemd.parse(output, [@unit, "other.service"])
  end

  defp manager(root, command, count \\ 1) do
    {:ok, pid} =
      Manager.start_link(
        root: root,
        count: count,
        prefix: "unifasty-test",
        command: command,
        interval: 60_000
      )

    :sys.get_state(pid)
    pid
  end

  defp current(root, start_id, slot \\ "0") do
    path = Path.join(root, slot)
    generation = Path.join(path, start_id)
    File.mkdir_p!(generation)
    File.chmod!(path, 0o700)
    File.chmod!(generation, 0o700)
    File.write!(Path.join(path, "current.json"), JSON.encode!(%{start_id: start_id}))
  end

  defp status(root), do: json(Path.join(root, "status.json"))
  defp json(path), do: path |> File.read!() |> JSON.decode!()

  defp audit(root) do
    root
    |> Path.join("audit.jsonl")
    |> File.read!()
    |> String.split("\n", trim: true)
    |> Enum.map(&JSON.decode!/1)
  end
end
