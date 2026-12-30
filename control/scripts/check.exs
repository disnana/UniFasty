alias UniFasty.Control.Fixtures

results = Map.new(Fixtures.check!(), fn {name, result} -> {name, result.actual} end)
IO.puts(JSON.encode!(results))
