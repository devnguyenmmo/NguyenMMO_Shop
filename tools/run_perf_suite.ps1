# Ch?y toàn b? benchmark before/after có th? tái l?p. Yêu c?u 2 bench server dang ch?y:
#   AFTER  (code hi?n t?i)          : python tools/perf_bench.py serve --root .  --port 5100
#   BEFORE (git HEAD, worktree)     : python tools/perf_bench.py serve --root ..\NguyenMMO_Shop_baseline --port 5101
# (xem docs/PERFORMANCE.md d? t?o DB clone shop_bench + worktree baseline)
param(
    [string]$OutDir = "docs/perf",
    [int]$ProductId = 2,
    [int]$CategoryId = 2,
    [string[]]$Targets = @('before', 'after')
)
$ErrorActionPreference = 'Continue'
Set-Location (Split-Path -Parent $PSScriptRoot)
$py = ".venv-local\Scripts\python.exe"
$locust = ".venv-local\Scripts\locust.exe"
New-Item -ItemType Directory -Force $OutDir | Out-Null
$paths = @('/', "/products/$ProductId", '/policy', '/auth/login', '/api-docs/')
$env:BENCH_PRODUCT_ID = "$ProductId"

foreach ($t in @(@{n='before'; p=5101}, @{n='after'; p=5100}) | Where-Object { $Targets -contains $_.n }) {
    $base = "http://127.0.0.1:$($t.p)"
    & $py tools/perf_bench.py web --base-url $base --paths $paths --concurrency 1 --requests 200 --warmup 20 --json-out "$OutDir/web_c1_$($t.n).json"
    & $py tools/perf_bench.py web --base-url $base --paths $paths --concurrency 5 --requests 300 --warmup 20 --json-out "$OutDir/web_c5_$($t.n).json"
    & $py tools/perf_bench.py telegram --base-url $base --concurrency 1 --requests 200 --warmup 10 --category-id $CategoryId --product-id $ProductId --json-out "$OutDir/tg_c1_$($t.n).json"
    & $py tools/perf_bench.py telegram --base-url $base --concurrency 4 --requests 200 --warmup 10 --category-id $CategoryId --product-id $ProductId --json-out "$OutDir/tg_c4_$($t.n).json"
    & $locust -f locustfile.py --headless -u 20 -r 5 -t 60s --host $base --csv "$OutDir/locust_$($t.n)" --only-summary 2>&1 | Select-Object -Last 14
}
