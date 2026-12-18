# ADF environment inventory for Windows PowerShell 5.1+
# Read-only: this script does not install software or change execution policy.

$ErrorActionPreference = 'Continue'
Write-Output '=== ADF Environment Check ==='
Write-Output ("Date: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
Write-Output ("OS: {0}" -f [System.Environment]::OSVersion.VersionString)
$PSVersionTable | Format-List PSVersion, PSEdition, Platform

function Show-Tool {
    param(
        [Parameter(Mandatory=$true)][string]$Label,
        [Parameter(Mandatory=$true)][string[]]$Candidates,
        [Parameter(Mandatory=$true)][string]$VersionArgs
    )
    Write-Output "`n--- $Label ---"
    $found = $false
    foreach ($candidate in $Candidates) {
        $commands = Get-Command $candidate -All -ErrorAction SilentlyContinue
        foreach ($command in $commands) {
            $found = $true
            Write-Output ("Command: {0}" -f $command.Name)
            if ($command.Source) { Write-Output ("Path: {0}" -f $command.Source) }
            elseif ($command.Definition) { Write-Output ("Definition: {0}" -f $command.Definition) }
            if ($command.Source -and $command.Source -match 'Microsoft\\WindowsApps') {
                Write-Warning 'This appears to be a Windows App Execution Alias; do not treat it as a confirmed runtime.'
            }
        }
    }
    if (-not $found) { Write-Output 'Not found on PATH.' }
    foreach ($candidate in $Candidates) {
        $exe = Get-Command $candidate -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($exe) {
            $resolvedPath = $exe.Source
            if ($resolvedPath -and $resolvedPath -match 'Microsoft\\WindowsApps') {
                Write-Warning ("Skipping App Execution Alias for {0}; verify a real interpreter/runtime is installed." -f $candidate)
                continue
            }
            Write-Output ("Version check: {0} {1}" -f $candidate, $VersionArgs)
            try { & $candidate $VersionArgs 2>&1 | ForEach-Object { Write-Output $_ } }
            catch { Write-Warning ("Could not execute {0}: {1}" -f $candidate, $_.Exception.Message) }
        }
    }
}

Show-Tool -Label 'Python' -Candidates @('python','py') -VersionArgs '--version'
Show-Tool -Label 'Node.js' -Candidates @('node') -VersionArgs '--version'
Show-Tool -Label 'npm (prefer CMD wrapper in PowerShell)' -Candidates @('npm.cmd','npm') -VersionArgs '--version'
Show-Tool -Label 'Git' -Candidates @('git') -VersionArgs '--version'
Show-Tool -Label 'winget' -Candidates @('winget') -VersionArgs '--version'

Write-Output "`n=== Notes ==="
Write-Output 'This check is read-only. It does not install packages, change PATH, or modify execution policy.'
Write-Output 'In PowerShell, use npm.cmd if npm.ps1 is blocked by execution policy.'
Write-Output 'A successful runtime version check does not guarantee framework/dependency compatibility.'
