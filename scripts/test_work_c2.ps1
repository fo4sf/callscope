# Opt-in Windows integration test. Supply trusted local paths to callscope.exe,
# x64 cl.exe (with sibling link.exe), C2Scope tools/x64check.py and python.exe.
# Only the CLI and tools run. The generated DLL has no entry point.
param(
    [Parameter(Mandatory)][string]$Cli,
    [Parameter(Mandatory)][string]$Compiler,
    [Parameter(Mandatory)][string]$Checker,
    [Parameter(Mandatory)][string]$Python
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false # Mismatches must exit 1.
$Cli, $Compiler, $Checker, $Python = foreach ($file in $Cli, $Compiler, $Checker, $Python) {
    (Get-Item -LiteralPath $file -ErrorAction Stop).FullName
}
$bin = Split-Path -Parent $Compiler
$linker = Join-Path $bin 'link.exe'

function Invoke-WorkJson([int]$expected, [string[]]$arguments) {
    $json = & $Cli work @arguments --queue queue.sqlite3 --json
    if ($LASTEXITCODE -ne $expected) { throw "work $($arguments[0]) exited $LASTEXITCODE. $json" }
    return ($json | ConvertFrom-Json)
}

function Get-SymbolVa([string]$name) {
    $map = Get-Content -Raw -LiteralPath 'target.map'
    if ($map -notmatch "\s$name\s+([0-9a-f]{16})\s+f\s") { throw "Missing map entry for $name" }
    return [Convert]::ToUInt64($Matches[1], 16).ToString('x')
}

$saved = @{}
foreach ($key in 'PATH','TEMP','TMP','CL','_CL_','LINK','_LINK_') {
    $saved[$key] = [Environment]::GetEnvironmentVariable($key)
}
$root = (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName
$name = 'callscope-c2-' + [guid]::NewGuid().ToString('N')
$dir = (New-Item -ItemType Directory -Path (Join-Path $root $name)).FullName
Push-Location -LiteralPath $dir
try {
    $env:TEMP = $env:TMP = $dir
    $env:PATH = "$bin;$env:PATH"
    $env:CL = $env:_CL_ = $env:LINK = $env:_LINK_ = $null
    $source = @'
extern "C" unsigned relay_helper(unsigned);
extern "C" __declspec(noinline) unsigned relay_probe(unsigned x) {
    return relay_helper(x + 5u) ^ 0x57u;
}
'@
    $source | Set-Content -Encoding ascii -LiteralPath target.cpp
    'extern "C" unsigned relay_helper(unsigned x) { return 7u * x + 11u; }' |
        Set-Content -Encoding ascii -LiteralPath helper.cpp
    & $Compiler /nologo /c /Gy /O2 /GS- /MT /W4 /WX target.cpp helper.cpp
    if ($LASTEXITCODE) { throw "cl.exe exited $LASTEXITCODE" }
    & $linker /NOLOGO /DLL /NOENTRY /NODEFAULTLIB /MACHINE:X64 /EXPORT:relay_probe /OPT:REF /OPT:NOICF /INCREMENTAL:NO /OUT:target.dll /MAP:target.map target.obj helper.obj
    if ($LASTEXITCODE) { throw "link.exe exited $LASTEXITCODE" }

    $probe = Get-SymbolVa relay_probe
    $helper = Get-SymbolVa relay_helper
    $candidate = $source.Replace('relay_probe', "FUN_$probe").Replace('relay_helper', "FUN_$helper")
    $wrong = ([Convert]::ToUInt64($helper, 16) + 1).ToString('x')
    $candidate.Replace('0x57u', '0x56u') | Set-Content -Encoding ascii -LiteralPath changed.cpp
    $candidate.Replace("FUN_$helper", "FUN_$wrong") | Set-Content -Encoding ascii -LiteralPath relocation.cpp
    $candidate | Set-Content -Encoding ascii -LiteralPath match.cpp
    # Keep this test script ASCII for Windows PowerShell. Exercise the UTF-8
    # request pipe using an accented filename on both check and replay.
    $unicodeSource = 'caf' + [char]0x00E9 + ' match.cpp'
    Copy-Item -LiteralPath match.cpp -Destination $unicodeSource

    $discovery = Invoke-WorkJson 0 @('discover','target.dll','--agent','lead')
    $next = @('next','--agent','worker','--goal','exact_bytes','--target','1')
    $step = Invoke-WorkJson 0 $next
    $claim = $step.task
    if ($step.state -ne 'claimed' -or $step.progress -ne 0 -or $step.function.origin -ne 'pdata') {
        throw 'Expected a new checkable assignment without prior credit'
    }
    $resume = Invoke-WorkJson 0 $next
    if ($resume.state -ne 'resume' -or $resume.task.token -ne $claim.token) { throw 'Lost lease on retry' }
    if ($discovery.inserted -ne 1 -or $claim.task -ne $discovery.preview[0].task) { throw 'Unexpected claim' }
    $verify = @('verify','--task',$claim.task,'--token',$claim.token,'--agent','worker',
                '--pe','target.dll','--python',$Python,'--checker',$Checker,'--compiler',$Compiler)
    foreach ($case in @(
        @('changed.cpp', 1, 'mismatch', 'code_bytes'),
        @('relocation.cpp', 1, 'mismatch', 'relocation_or_resolution'),
        @($unicodeSource, 0, 'exact', $null)
    )) {
        $file, $code, $status, $reason = $case
        $reply = Invoke-WorkJson $code ($verify + @('--source', $file))
        $receipt = $reply.receipt
        $result = $receipt.result
        if ($reply.status -ne $status -or $result.status -ne $status -or $result.reason -ne $reason -or
            $receipt.function.name -ne 'relay_probe' -or $receipt.function.origin -ne 'pdata' -or
            $receipt.source_sha256 -ne (Get-FileHash -LiteralPath $file).Hash -or
            $result.checker -ne 'x64check.compare' -or $result.relocations -ne 1) {
            throw "Unexpected verification for $file. $($reply | ConvertTo-Json -Depth 5 -Compress)"
        }
        Write-Output "PASS $file $status $reason"
    }
    $review = @('--task',$claim.task,'--token',$claim.token,'--agent','reviewer')
    $replay = @('replay') + $review + @('--pe','target.dll','--checker',$Checker,'--compiler',$Compiler,'--python',$Python)
    $null = Invoke-WorkJson 0 @('submit','--agent','worker','--task',$claim.task,'--token',$claim.token,
                               '--source','match.cpp','--evidence','match.cpp')
    $pending = Invoke-WorkJson 0 $next
    if ($pending.state -ne 'waiting' -or $pending.progress -ne 0) { throw 'Premature exact credit' }
    $before = (Get-FileHash -LiteralPath queue.sqlite3).Hash
    $null = Invoke-WorkJson 1 ($replay + @('--source','changed.cpp'))
    $again = Invoke-WorkJson 0 ($replay + @('--source','match.cpp'))
    if ($again.status -ne 'exact' -or (Get-FileHash -LiteralPath queue.sqlite3).Hash -ne $before) {
        throw 'Independent replay failed or changed the queue'
    }
    $null = Invoke-WorkJson 1 (@('accept') + $review + @('--source','match.cpp'))
    $null = Invoke-WorkJson 1 ($replay + @('--record','--source','changed.cpp'))
    if ((Get-FileHash -LiteralPath queue.sqlite3).Hash -ne $before) { throw 'Invalid request wrote to queue' }
    $recorded = Invoke-WorkJson 0 ($replay + @('--record','--source',$unicodeSource))
    if (!$recorded.recorded -or $recorded.replay_id -lt 1) { throw 'Missing replay receipt' }
    if ((Invoke-WorkJson 0 $next).state -ne 'waiting') { throw 'Unaccepted replay earned credit' }
    $null = Invoke-WorkJson 1 @('accept','--task',$claim.task,'--token',$claim.token,'--agent','another','--source','match.cpp')
    $null = Invoke-WorkJson 1 (@('accept') + $review + @('--source','changed.cpp'))
    $null = Invoke-WorkJson 0 (@('accept') + $review + @('--source','match.cpp'))
    $final = Invoke-WorkJson 0 @('snapshot')
    if ($final.counts.exact -ne 1 -or $final.counts.exact_bytes -ne $again.receipt.function.size) {
        throw 'Expected exactly one accepted match'
    }
    $done = Invoke-WorkJson 0 $next
    if ($done.state -ne 'reached' -or $done.progress -ne $final.counts.exact_bytes -or $null -ne $done.task) {
        throw 'Goal and board disagree after recorded review'
    }
    Write-Output "PASS goal stopped on $($done.progress) accepted bytes"
    $checks = Invoke-WorkJson 0 @('checks','--task',$claim.task)
    if ($checks.replays.Count -ne 1 -or $checks.replays[0].reviewer -ne 'reviewer' -or
        $final.tasks[0].replayed_by -ne 'reviewer') { throw 'Missing independent replay attribution' }
    Write-Output 'PASS recorded independent replay and source-bound acceptance'
} finally {
    Pop-Location
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
    $item = Get-Item -LiteralPath $dir
    if ($item.FullName -ne [IO.Path]::Combine($root, $name) -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected temporary directory. Cleanup skipped.'
    }
    Remove-Item -LiteralPath $item.FullName -Recurse -Force
}
