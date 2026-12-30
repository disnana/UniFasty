$ErrorActionPreference = "Stop"
$root = Join-Path $PSScriptRoot "../../.."
$id = "unifasty-p3-scylla-" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
$network = "$id-private"
$download = "$id-download"
$client = "$id-client"
$nodes = 1..3 | ForEach-Object { "$id-node-$_" }
$image = "scylladb/scylla:2025.4.7"
$containers = [System.Collections.Generic.List[string]]::new()
$networks = [System.Collections.Generic.List[string]]::new()

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker $($args[0]) failed" }
}

function Wait-Nodes([int]$count) {
    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    do {
        $status = & docker exec $nodes[0] nodetool status 2>$null
        if ($LASTEXITCODE -eq 0 -and @($status -match "^UN ").Count -eq $count) { return }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Expected $count up/normal ScyllaDB nodes"
}

function Wait-Step([string]$label) {
    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    do {
        & docker exec $client test -f "/tmp/p3-scylla-$label"
        if ($LASTEXITCODE -eq 0) { return }
        & docker exec $client test -f /tmp/p3-scylla.exit
        if ($LASTEXITCODE -eq 0) { throw "ScyllaDB fixture exited before $label" }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "ScyllaDB fixture did not reach $label"
}

try {
    Invoke-Docker network create --internal $network | Out-Null
    $networks.Add($network)
    Invoke-Docker network create $download | Out-Null
    $networks.Add($download)
    Invoke-Docker run --detach --network $network --name $client python:3.12-alpine sleep 1200 | Out-Null
    $containers.Add($client)
    Invoke-Docker network connect $download $client
    Invoke-Docker exec $client pip install scylla-driver==3.29.11 jsonschema==4.25.1 | Out-Null
    Invoke-Docker network disconnect $download $client

    $options = @("--smp", "2", "--memory", "1G", "--overprovisioned", "1",
                 "--developer-mode", "1", "--reactor-backend=epoll", "--skip-wait-for-gossip-to-settle", "0")
    foreach ($i in 0..2) {
        $seed = if ($i -gt 0) { @("--seeds", $nodes[0]) } else { @() }
        Invoke-Docker run --detach --network $network --name $nodes[$i] $image @options @seed | Out-Null
        $containers.Add($nodes[$i])
        Wait-Nodes ($i + 1)
    }
    Invoke-Docker exec $nodes[0] scylla --version
    Invoke-Docker exec $client python --version
    Invoke-Docker cp (Join-Path $root "python/unifasty") "${client}:/tmp/unifasty"
    Invoke-Docker cp (Join-Path $PSScriptRoot "acceptance.py") "${client}:/tmp/acceptance.py"
    Invoke-Docker exec --detach -e PYTHONPATH=/tmp $client sh -c 'python /tmp/acceptance.py "$@" > /tmp/p3-scylla.log 2>&1; echo "$?" > /tmp/p3-scylla.exit' sh @nodes

    Wait-Step "ready-for-first-stop"
    Invoke-Docker stop -t 20 $nodes[2] | Out-Null
    Wait-Nodes 2
    Invoke-Docker exec $client touch /tmp/p3-scylla-first-stopped
    Wait-Step "one-down-quorum-passed"
    Invoke-Docker stop -t 20 $nodes[1] | Out-Null
    Wait-Nodes 1
    Invoke-Docker exec $client touch /tmp/p3-scylla-second-stopped
    Wait-Step "two-down-quorum-unavailable"
    Invoke-Docker start $nodes[1] $nodes[2] | Out-Null
    Invoke-Docker exec $client touch /tmp/p3-scylla-nodes-restarted
    Wait-Step "passed"
} finally {
    if ($containers.Contains($client)) { & docker exec $client cat /tmp/p3-scylla.log 2>$null }
    foreach ($container in $containers) { & docker rm --force --volumes $container | Out-Null }
    foreach ($ownedNetwork in $networks) { & docker network rm $ownedNetwork | Out-Null }
}
