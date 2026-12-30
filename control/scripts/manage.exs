alias UniFasty.Control.Manager

case {:os.type(), System.argv()} do
  {{:unix, :linux}, [root, count, prefix]} ->
    case Integer.parse(count) do
      {count, ""} ->
        child =
          {Manager,
           root: root, count: count, prefix: prefix, system: System.get_env("UF_SYSTEM") == "1"}

        {:ok, supervisor} =
          Supervisor.start_link([child], strategy: :one_for_one, max_restarts: 3, max_seconds: 30)

        ref = Process.monitor(supervisor)

        receive do
          {:DOWN, ^ref, :process, ^supervisor, _reason} -> System.halt(1)
        end

      _ ->
        Mix.raise("COUNT must be an integer in 1..32")
    end

  _ ->
    Mix.raise("Linux usage: mix run scripts/manage.exs ROOT COUNT PREFIX")
end
