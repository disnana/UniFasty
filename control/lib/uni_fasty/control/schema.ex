defmodule UniFasty.Control.Schema do
  @moduledoc false

  @annotations ~w($schema title description)
  @keywords_by_type %{
    "object" => ~w(properties required additionalProperties),
    "array" => ~w(items minItems maxItems),
    "integer" => ~w(minimum maximum),
    "string" => ~w(minLength maxLength pattern enum),
    "boolean" => []
  }

  def compile!(%{"type" => type} = schema) when is_map_key(@keywords_by_type, type) do
    allowed = ["type" | @annotations] ++ Map.fetch!(@keywords_by_type, type)

    Map.new(schema, fn {key, value} ->
      unless key in allowed do
        raise ArgumentError, "unsupported schema keyword: #{inspect(key)}"
      end

      {key, compile_keyword!(key, value)}
    end)
  end

  def compile!(_schema), do: raise(ArgumentError, "expected a schema with a supported type")

  def valid?(%{"type" => "object"} = schema, value) when is_map(value) do
    required = Map.get(schema, "required", [])
    properties = Map.get(schema, "properties", %{})
    additional_properties = Map.get(schema, "additionalProperties", true)

    Enum.all?(required, &Map.has_key?(value, &1)) and
      Enum.all?(value, fn {key, item} ->
        case Map.fetch(properties, key) do
          {:ok, property} -> valid?(property, item)
          :error -> additional_properties
        end
      end)
  end

  def valid?(%{"type" => "array"} = schema, value) when is_list(value) do
    items = Map.get(schema, "items")

    within?(length(value), schema, "minItems", "maxItems") and
      (is_nil(items) or Enum.all?(value, &valid?(items, &1)))
  end

  def valid?(%{"type" => "integer"} = schema, value) when is_integer(value) do
    within?(value, schema, "minimum", "maximum")
  end

  def valid?(%{"type" => "string"} = schema, value) when is_binary(value) do
    pattern = Map.get(schema, "pattern")
    choices = Map.get(schema, "enum")

    String.valid?(value) and
      within?(length(String.codepoints(value)), schema, "minLength", "maxLength") and
      (is_nil(pattern) or Regex.match?(pattern, value)) and
      (is_nil(choices) or value in choices)
  end

  def valid?(%{"type" => "boolean"}, value), do: is_boolean(value)
  def valid?(_schema, _value), do: false

  defp compile_keyword!(key, value)
       when key in ["type" | @annotations] and is_binary(value),
       do: value

  defp compile_keyword!("additionalProperties", false), do: false

  defp compile_keyword!("properties", properties) when is_map(properties) do
    Map.new(properties, fn {key, schema} -> {key, compile!(schema)} end)
  end

  defp compile_keyword!("items", schema), do: compile!(schema)

  defp compile_keyword!(key, values) when key in ["required", "enum"] and is_list(values) do
    if (key == "required" or values != []) and Enum.all?(values, &is_binary/1) and
         length(Enum.uniq(values)) == length(values) do
      values
    else
      invalid_keyword!(key)
    end
  end

  defp compile_keyword!(key, value)
       when key in ["minimum", "maximum"] and is_integer(value),
       do: value

  defp compile_keyword!(key, value)
       when key in ["minLength", "maxLength", "minItems", "maxItems"] and
              is_integer(value) and value >= 0,
       do: value

  defp compile_keyword!("pattern", "^" <> body_with_anchor)
       when byte_size(body_with_anchor) > 0 do
    body_size = byte_size(body_with_anchor) - 1

    case body_with_anchor do
      <<body::binary-size(body_size), "$">> ->
        compile_pattern!(body)

      _ ->
        invalid_keyword!("pattern")
    end
  end

  defp compile_keyword!(key, _value), do: invalid_keyword!(key)

  defp compile_pattern!(body) do
    if Regex.match?(~r/\A[\x20-\x7e]+\z/, body) do
      Regex.compile!("\\A(?:#{body})\\z", "u")
    else
      invalid_keyword!("pattern")
    end
  end

  defp invalid_keyword!(key), do: raise(ArgumentError, "invalid schema keyword value: #{key}")

  defp within?(value, schema, minimum, maximum) do
    value >= Map.get(schema, minimum, value) and value <= Map.get(schema, maximum, value)
  end
end
