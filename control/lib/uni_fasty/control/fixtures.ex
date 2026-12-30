defmodule UniFasty.Control.Fixtures do
  @moduledoc false

  alias UniFasty.Control.Schema

  @directory Path.expand("../../../../contracts", __DIR__)
  @contracts ~w(release snapshot operation config probe)

  def check! do
    schemas =
      Map.new(@contracts, fn name ->
        {name, Schema.compile!(read!("#{name}.schema.json"))}
      end)

    cases = read!("cases.json")

    unless is_list(cases) and cases != [] do
      raise ArgumentError, "expected a nonempty array of contract cases"
    end

    Enum.reduce(cases, %{}, fn
      %{"name" => name, "schema" => schema, "valid" => expected, "value" => value}, results
      when is_binary(name) and is_boolean(expected) ->
        if Map.has_key?(results, name) do
          raise ArgumentError, "duplicate contract case name"
        end

        actual = Schema.valid?(Map.fetch!(schemas, schema), value)
        Map.put(results, name, %{actual: actual, expected: expected})

      _, _results ->
        raise ArgumentError, "invalid contract case"
    end)
  end

  def decode!(input) do
    decoders = [
      object_start: fn _ -> %{} end,
      object_push: fn key, value, object ->
        if Map.has_key?(object, key), do: raise(ArgumentError, "duplicate JSON object key")
        Map.put(object, key, value)
      end,
      object_finish: fn object, previous -> {object, previous} end
    ]

    case JSON.decode(input, nil, decoders) do
      {decoded, nil, ""} -> decoded
      _ -> raise ArgumentError, "invalid JSON"
    end
  end

  defp read!(filename), do: @directory |> Path.join(filename) |> File.read!() |> decode!()
end
