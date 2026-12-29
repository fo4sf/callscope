# Disposable GitHub-hosted Windows runner only. No disk selector is accepted.
# Provision only a fresh file. Every operation is scoped to that image.
#Requires -Version 7.2
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or
    $env:GITHUB_SERVER_URL -cne 'https://github.com' -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]*$' -or
    [string]::IsNullOrWhiteSpace($env:ImageVersion)) {
    throw 'Requires a disposable GitHub-hosted Windows Actions runner.'
}
if ([string]::IsNullOrWhiteSpace($env:CALLSCOPE_MSVC_BIN) -or
    -not (Test-Path -LiteralPath (Join-Path $env:CALLSCOPE_MSVC_BIN 'cl.exe') -PathType Leaf)) {
    throw 'Missing CI compiler bundle.'
}
# The self-test alone cannot prove where a compiler writes intermediates.
# Record the actual version and exercise the temp paths independently.
$cl = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $env:CALLSCOPE_MSVC_BIN 'cl.exe'))
$version = $cl.FileMajorPart, $cl.FileMinorPart, $cl.FileBuildPart, $cl.FilePrivatePart -join '.'
Write-Host "Bounded scratch test with cl.exe $version"

$capacity = 64MB
$runnerTemp = Get-Item -LiteralPath $env:RUNNER_TEMP -Force
if (-not $runnerTemp.PSIsContainer -or $runnerTemp.FullName -notmatch '^[A-Za-z]:\\[A-Za-z0-9._ \\-]+$' -or
    ($runnerTemp.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected runner temp path.'
}
$dir = Join-Path $runnerTemp.FullName ('callscope-vhd-' + [guid]::NewGuid().ToString('N'))
$image = Join-Path $dir 'scratch.vhd'
$plan = Join-Path $dir 'create.txt'
$previous = $env:CALLSCOPE_TEST_VOLUME
$priorRoots = [IO.Directory]::GetLogicalDrives()
$mountAttempted = $false
$ownsImage = $false

function Assert-PrivateScratchFile {
    $parent = Get-Item -LiteralPath $dir -Force
    $file = Get-Item -LiteralPath $image -Force
    if ($parent.Parent.FullName -ne $runnerTemp.FullName -or $file.DirectoryName -ne $dir -or
        $file.FullName -ne $image -or $file.PSIsContainer -or
        (($parent.Attributes -bor $file.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Lost the private CI image path.'
    }
}

function Get-PrivateScratchImage {
    Assert-PrivateScratchFile
    $objects = @(Get-DiskImage -ImagePath $image -StorageType VHD)
    if ($objects.Count -ne 1 -or $objects[0].ImagePath -ne $image -or
        $objects[0].CimInstanceProperties['StorageType'].Value -ne 2) {
        throw 'Cannot establish VHD ownership.'
    }
    return $objects[0]
}

function Get-PrivateScratchDisk([string]$Style, [int]$Partitions) {
    # The provider can take time to publish an attachment or partition change.
    # A transient query failure never broadens the scope of the next query.
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $mounted = Get-PrivateScratchImage
            if ($i -eq 0) { Write-Host "Checking image attached=$($mounted.Attached) bytes=$($mounted.Size)" }
            if ($mounted.Attached -and $mounted.Size -eq $capacity -and
                $null -ne $mounted.Number -and $mounted.DevicePath -eq ('\\.\PhysicalDrive' + $mounted.Number)) {
                $disks = @($mounted | Get-Disk)
                if ($disks.Count -eq 1) {
                    $d = $disks[0]
                    if ($i -eq 0) {
                        Write-Host "Device bus=$($d.BusType) style=$($d.PartitionStyle) partitions=$($d.NumberOfPartitions) bytes=$($d.Size)"
                    }
                    if ($d.Number -eq $mounted.Number -and $d.Size -eq $capacity -and
                        $d.CimInstanceProperties['BusType'].Value -eq 15 -and
                        $d.IsBoot -eq $false -and $d.IsSystem -eq $false -and
                        $d.IsReadOnly -eq $false -and $d.IsOffline -eq $false -and
                        $d.PartitionStyle -eq $Style -and $d.NumberOfPartitions -eq $Partitions -and
                        -not [string]::IsNullOrWhiteSpace($d.Path) -and
                        @(Get-Partition -Disk $d).Count -eq $Partitions) {
                        return $d
                    }
                }
            }
        } catch {
            if ($i -eq 59) { throw }
        }
        Start-Sleep -Seconds 1
    }
    throw "Could not confirm a file-backed private 64 MiB image in $Style state with $Partitions partitions."
}

function Disconnect-PrivateScratchImage {
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $own = Get-PrivateScratchImage
            if ($own.Attached -eq $false) { return }
            if ($own.Attached -eq $true) {
                Dismount-DiskImage -ImagePath $image -StorageType VHD -Confirm:$false | Out-Null
            }
        } catch {
            if ($i -eq 59) { throw }
        }
        Start-Sleep -Seconds 1
    }
    throw 'Cannot confirm the private image detached. Leaving the file intact.'
}

# Fail on a name collision, including an existing empty directory.
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    if (Test-Path -LiteralPath $image) { throw 'Refusing any pre-existing image.' }
    $line = 'create vdisk file="' + $image + '" maximum=64 type=fixed'
    [IO.File]::WriteAllLines($plan, [string[]]@($line, 'exit'), [Text.Encoding]::ASCII)
    & "$env:SystemRoot\System32\diskpart.exe" /s $plan
    if ($LASTEXITCODE -ne 0) { throw "Creating the CI image failed with exit $LASTEXITCODE." }
    Assert-PrivateScratchFile
    $ownsImage = $true
    # A fixed VHD has exactly 64 MiB of sectors followed by a 512-byte footer.
    # Disk type 2 occupies four big-endian bytes starting at footer offset 60.
    $file = [IO.File]::OpenRead($image)
    try {
        if ($file.Length -ne ($capacity + 512)) { throw 'Unexpected VHD file length.' }
        $file.Position = $capacity
        $footer = [byte[]]::new(512)
        if ($file.Read($footer,0,512) -ne 512 -or
            [Text.Encoding]::ASCII.GetString($footer,0,8) -cne 'conectix' -or
            [BitConverter]::ToString($footer,60,4) -cne '00-00-00-02') {
            throw 'Expected a newly created fixed VHD.'
        }
    } finally { $file.Dispose() }

    # Use the ordinary physical-disk access model on the new device. Do not
    # copy the backing file's private ACL onto the volume or give packages
    # access to the backing file. NTFS continues to enforce per-job ACLs.
    # Allow DiskPart time to exit fully before starting its second script.
    Start-Sleep -Seconds 15
    Assert-PrivateScratchFile
    if ((Get-PrivateScratchImage).Attached -ne $false) { throw 'Unexpected attachment.' }
    $select = 'select vdisk file="' + $image + '"'
    [IO.File]::WriteAllLines($plan, [string[]]@($select, 'attach vdisk', 'exit'), [Text.Encoding]::ASCII)
    $mountAttempted = $true
    & "$env:SystemRoot\System32\diskpart.exe" /s $plan
    if ($LASTEXITCODE -ne 0) { throw "Attaching the CI image failed with exit $LASTEXITCODE." }
    $raw = Get-PrivateScratchDisk 'RAW' 0
    Initialize-Disk -InputObject $raw -PartitionStyle MBR -Confirm:$false
    $initialized = Get-PrivateScratchDisk 'MBR' 0
    if ($initialized.Path -ne $raw.Path) { throw 'Disk identity changed after initialization.' }
    $created = @(New-Partition -InputObject $initialized -UseMaximumSize -AssignDriveLetter)
    if ($created.Count -ne 1) { throw 'Expected exactly one new scratch partition.' }

    $disk = Get-PrivateScratchDisk 'MBR' 1
    $parts = @(Get-Partition -Disk $disk)
    if ($disk.Path -ne $raw.Path -or $parts.Count -ne 1 -or
        [string]::IsNullOrWhiteSpace($created[0].ObjectId) -or $parts[0].ObjectId -ne $created[0].ObjectId -or
        $parts[0].IsBoot -ne $false -or $parts[0].IsSystem -ne $false -or
        $parts[0].Size -gt $capacity -or $parts[0].Size -lt 32MB) {
        throw 'Refusing to format an unverified partition.'
    }
    Format-Volume -Partition $parts[0] -FileSystem NTFS -NewFileSystemLabel CS_SCRATCH -Confirm:$false | Out-Null
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        $volumes = @(Get-Volume -Partition $parts[0] -ErrorAction SilentlyContinue)
        if ($volumes.Count -eq 1 -and $volumes[0].FileSystem -eq 'NTFS' -and
            $volumes[0].FileSystemLabel -ceq 'CS_SCRATCH' -and $volumes[0].DriveLetter -match '^[A-Z]$') {
            $drive = [string]$volumes[0].DriveLetter + ':'
            $root = $drive + '\'
            if ($priorRoots -contains $root) { throw 'Refusing an existing drive.' }
            if ([IO.Directory]::Exists($root)) { $ready = $true; break }
        }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw 'The private NTFS volume did not become ready.' }
    $scratch = Join-Path $root 'CallScopeScratch'
    New-Item -ItemType Directory -Path $scratch | Out-Null
    $env:CALLSCOPE_TEST_VOLUME = $drive
    $log = & cargo test --locked -p callscope-verifier --test sandbox_windows bounded_volume_ci -- --ignored --exact --nocapture 2>&1 |
        ForEach-Object { Write-Host $_; [string]$_ }
    if ($LASTEXITCODE -ne 0) { throw "The bounded-volume control failed with exit $LASTEXITCODE." }
    # A successful write through the working directory alone misses Windows
    # redirecting the compiler's intermediate files to the package profile.
    $required = @(
        'bounded_volume_ci ordinary storage=success disposable filesystem=OS 112'
        'bounded_volume_ci 65 MiB single write outside=success inside=OS 112 cleanup=empty'
        'bounded_volume_ci TEMP TMP _CL_ writes verified'
        'bounded_volume_ci _CL_ single write OS 112'
        'bounded_volume_ci explicit cancellation cleanup verified'
        'bounded_volume_ci timeout and hard kill cleanup verified'
        'bounded_volume_ci stale link removed without traversal'
        'bounded_volume_ci check after kill reclaimed both workspaces'
        'bounded_volume_ci rejected 2 MiB and compiled x64 COFF at 64 MiB'
        'bounded_volume_ci OK'
    )
    foreach ($marker in $required) {
        if ($log -cnotcontains $marker) { throw "Missing proof from sandbox_windows: $marker" }
    }
    $entry = Get-Item -LiteralPath $scratch -Force
    if (-not $entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        @(Get-ChildItem -LiteralPath $scratch -Force).Count -ne 0) {
        throw 'Scratch directory or marker cleanup failed.'
    }
    Write-Host 'Verified the private scratch directory is empty.'
} finally {
    $env:CALLSCOPE_TEST_VOLUME = $previous
    if ($mountAttempted) { Disconnect-PrivateScratchImage }
    if ($ownsImage) {
        Assert-PrivateScratchFile
        Remove-Item -LiteralPath $image -ErrorAction Stop
        Write-Host 'Disposable image detached and removed.'
    }
    if (Test-Path -LiteralPath $plan -PathType Leaf) { Remove-Item -LiteralPath $plan }
    [IO.Directory]::Delete($dir, $false)
}
