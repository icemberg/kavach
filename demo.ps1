# Kavach on a local cluster, with one command (Windows PowerShell). The same as demo.sh:
# a minikube cluster with Cilium + Hubble, the demo shop, and the web console from the Docker image.
#
#   .\demo.ps1           start, or reuse, everything; prints the console address and a one-time account
#   .\demo.ps1 stop      stop the console and the cluster (both are kept for the next start)
#   .\demo.ps1 delete    remove the console, its data and the cluster
#
# Needs: Docker Desktop (about 8 GB of memory for Docker), minikube, kubectl. Nothing else: Kavach runs in its image.
# Optional: $env:SIE_API_KEY = "..." first, for Superlinked SIE and the LLM investigator (otherwise local stand-ins).
param([ValidateSet("up", "stop", "delete")] [string] $Action = "up")
$ErrorActionPreference = "Continue"   # native tools write progress to stderr; exit codes are checked
Set-Location $PSScriptRoot

$Profile_ = "kavach"                       # minikube profile = kubectl context = Docker network
$Image = if ($env:KAVACH_IMAGE) { $env:KAVACH_IMAGE } else { "ghcr.io/icemberg/kavach:0.8.1" }
$Port = if ($env:KAVACH_PORT) { $env:KAVACH_PORT } else { "8765" }
$Console = "kavach-console"
$Volume = "kavach-data"

function Say($text) { Write-Host "`n== $text" }
function Need($tool, $url) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { Write-Host "Please install $tool first: $url"; exit 1 }
}
function Run { & $args[0] $args[1..($args.Count - 1)]; if ($LASTEXITCODE -ne 0) { throw "failed: $($args -join ' ')" } }
Need docker "https://docs.docker.com/get-docker/"
Need minikube "https://minikube.sigs.k8s.io/docs/start/"
Need kubectl "https://kubernetes.io/docs/tasks/tools/"
docker info *> $null
if ($LASTEXITCODE -ne 0) { Write-Host "Docker is not running. Start Docker Desktop, then run this again."; exit 1 }

if ($Action -eq "stop") { docker rm -f $Console *> $null; minikube -p $Profile_ stop; exit 0 }
if ($Action -eq "delete") { docker rm -f $Console *> $null; docker volume rm $Volume *> $null; minikube -p $Profile_ delete; exit 0 }

Say "1/5 Cluster: minikube '$Profile_' with Cilium (Hubble on) and metrics-server"
$api = minikube -p $Profile_ status --format "{{.APIServer}}" 2> $null
if ($api -ne "Running") {
    Run minikube start -p $Profile_ --driver=docker --cni=cilium --memory=3500mb --cpus=4 --kubernetes-version=v1.30.0
    Run minikube -p $Profile_ addons enable metrics-server
}
Run kubectl --context $Profile_ -n kube-system rollout status ds/cilium --timeout=300s

Say "2/5 Demo shop (namespace shop) and Kavach's RBAC"
Run kubectl --context $Profile_ apply -f deploy/rbac.yaml -f deploy/demo/shop.yaml
Run kubectl --context $Profile_ -n shop wait --for=condition=Available deployment --all --timeout=300s

Say "3/5 Kavach image: $Image"
docker image inspect $Image *> $null
if ($LASTEXITCODE -ne 0) {
    docker pull $Image 2> $null
    if ($LASTEXITCODE -ne 0) { Write-Host "Building it from this folder (about 10 minutes, once)"; Run docker build -t $Image . }
}

Say "4/5 Access for the console: the cluster's address on the '$Profile_' Docker network, and an account"
Run docker volume create $Volume | Out-Null
$ip = (minikube -p $Profile_ ip).Trim()
$kubeconfig = (kubectl config view --flatten --minify --context $Profile_) -replace "server: https://.*", "server: https://${ip}:8443"
$kubeconfig -join "`n" | docker run --rm -i -v "${Volume}:/data" --entrypoint sh $Image -c "umask 077; cat > /data/kubeconfig"
if ($LASTEXITCODE -ne 0) { throw "could not write the kubeconfig into the volume" }
$chars = [char[]]"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
$bytes = New-Object byte[] 20
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)   # works in PowerShell 5.1 and 7
$password = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
$users = docker run --rm -v "${Volume}:/data" $Image users --file /data/users.json list 2> $null
$verb = if ($users -match "demo") { @("password", "demo") } else { @("add", "demo", "--role", "admin") }
$password | docker run --rm -i -v "${Volume}:/data" $Image users --file /data/users.json @verb --password-stdin | Out-Null
if ($LASTEXITCODE -ne 0) { throw "could not create the console account" }

Say "5/5 Console"
docker rm -f $Console *> $null
$extra = if ($env:SIE_API_KEY) { @("-e", "SIE_API_KEY") } else { @() }      # the key goes from your session to the container
$sie = if ($env:SIE_API_KEY) { @() } else { @("--sie", "local") }
# The console listens on all addresses inside the container; Docker publishes it on this machine's 127.0.0.1 only.
Run docker run -d --name $Console --network $Profile_ -p "127.0.0.1:${Port}:${Port}" -v "${Volume}:/data" `
    -e KUBECONFIG=/data/kubeconfig @extra $Image `
    ui --host 0.0.0.0 --insecure-http --port $Port --no-browser --users /data/users.json @sie | Out-Null
$up = $false
for ($i = 0; $i -lt 90 -and -not $up; $i++) {
    try { Invoke-WebRequest "http://127.0.0.1:$Port/healthz" -UseBasicParsing -TimeoutSec 2 | Out-Null; $up = $true }
    catch { Start-Sleep 2 }
}
if (-not $up) { Write-Host "The console did not start:"; docker logs $Console | Select-Object -Last 20; exit 1 }

$sieText = if ($env:SIE_API_KEY) { "Superlinked SIE (your key)" } else { "local stand-ins (`$env:SIE_API_KEY = '...' for SIE and the LLM investigator)" }
Write-Host @"

Kavach is running.
  Console:   http://127.0.0.1:$Port
  Account:   demo
  Password:  $password      (new at every start; only on this machine)
  SIE:       $sieText

In the console: run a scene (or "Run all"), and approve or reject each fix it asks for.
Logs: docker logs -f $Console        Stop: .\demo.ps1 stop        Remove everything: .\demo.ps1 delete
"@
