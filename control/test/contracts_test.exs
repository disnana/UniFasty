defmodule UniFasty.Control.ContractsTest do
  use ExUnit.Case, async: true

  alias UniFasty.Control.{Fixtures, Schema}

  test "all shared contract cases yield their expected result" do
    for {name, %{actual: actual, expected: expected}} <- Fixtures.check!() do
      assert actual == expected, "unexpected validation result for #{name}"
    end
  end

  test "unknown schema keywords are rejected even in an optional nested property" do
    assert_raise ArgumentError, ~r/unsupported schema keyword: "const"/, fn ->
      Schema.compile!(%{
        "type" => "object",
        "properties" => %{"optional" => %{"type" => "integer", "const" => 1}},
        "additionalProperties" => false
      })
    end
  end

  test "duplicate JSON keys are rejected after escape processing" do
    assert_raise ArgumentError, "duplicate JSON object key", fn ->
      Fixtures.decode!(~S({"nested":{"id":1,"\u0069d":2}}))
    end
  end

  test "integer values exclude decimal, exponent and boolean values" do
    schema = Schema.compile!(%{"type" => "integer"})

    assert Schema.valid?(schema, Fixtures.decode!("1"))

    for input <- ~w(1.0 1e0 true) do
      refute Schema.valid?(schema, Fixtures.decode!(input))
    end
  end

  test "string lengths count codepoints and anchors reject trailing newlines" do
    two_codepoints = Schema.compile!(%{"type" => "string", "minLength" => 2, "maxLength" => 2})
    ascii = Schema.compile!(%{"type" => "string", "pattern" => "^[a-z]+$"})

    assert Schema.valid?(two_codepoints, "e\u0301")
    refute Schema.valid?(two_codepoints, "é")
    assert Schema.valid?(ascii, "yes")
    refute Schema.valid?(ascii, "yes\n")
  end
end
