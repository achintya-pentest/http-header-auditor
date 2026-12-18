# ADF Framework Self-Check (Read-Only, PowerShell 5.1+)
# Verifies AGENTS.md, the 6 SKILL.md frontmatters (name + description only), and all 10 canonical templates.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$failures = 0

function Write-Check {
    param(
        [bool]$Ok,
        [string]$Message
    )
    if ($Ok) {
        Write-Output "[PASS] $Message"
    } else {
        Write-Output "[FAIL] $Message"
        $script:failures++
    }
}

Write-Output "=== ADF v0.3 Framework Self-Check ==="
Write-Output "Root: $root"

# 1. Verify AGENTS.md
$agentsPath = Join-Path $root 'AGENTS.md'
$agentsOk = (Test-Path $agentsPath) -and ((Get-Item $agentsPath).Length -gt 0)
Write-Check $agentsOk "AGENTS.md exists and is non-empty"

# 2. Verify all 6 Skills and their frontmatter (name + description only)
$expectedSkills = @(
    'adf-project-intake',
    'adf-architecture-planning',
    'adf-implementation',
    'adf-qa-debugging',
    'adf-security-review',
    'adf-release-readiness'
)

foreach ($skill in $expectedSkills) {
    $skillPath = Join-Path $root ".agents\skills\$skill\SKILL.md"
    if (-not (Test-Path $skillPath)) {
        Write-Check $false "Skill '$skill': SKILL.md missing"
        continue
    }

    $lines = Get-Content -Path $skillPath
    if ($lines.Count -lt 4 -or $lines[0].Trim() -ne '---') {
        Write-Check $false "Skill '$skill': missing opening YAML frontmatter '---'"
        continue
    }

    $endIdx = -1
    for ($i = 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -eq '---') {
            $endIdx = $i
            break
        }
    }

    if ($endIdx -lt 2) {
        Write-Check $false "Skill '$skill': missing closing YAML frontmatter '---'"
        continue
    }

    $keys = @()
    $nameVal = ''
    $descVal = ''
    for ($i = 1; $i -lt $endIdx; $i++) {
        $line = $lines[$i]
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^([A-Za-z0-9_-]+)\s*:\s*(.*)$') {
            $k = $Matches[1]
            $v = $Matches[2].Trim()
            $keys += $k
            if ($k -eq 'name') { $nameVal = $v }
            elseif ($k -eq 'description') { $descVal = $v }
        } else {
            $keys += 'INVALID_LINE'
        }
    }

    $sortedKeys = ($keys | Sort-Object) -join ','
    $frontmatterOk = ($sortedKeys -eq 'description,name') -and ($nameVal -eq $skill) -and (-not [string]::IsNullOrWhiteSpace($descVal))
    Write-Check $frontmatterOk "Skill '$skill': valid frontmatter (name + description only)"
}

# 3. Verify all 10 canonical templates exist
$expectedTemplates = @(
    'PROJECT-BRIEF-TEMPLATE.md',
    'REQUIREMENTS-TEMPLATE.md',
    'ARCHITECTURE-TEMPLATE.md',
    'ENVIRONMENT-TEMPLATE.md',
    'WORK-QUEUE-TEMPLATE.md',
    'DECISION-LOG-TEMPLATE.md',
    'RISK-REGISTER-TEMPLATE.md',
    'TEST-REPORT-TEMPLATE.md',
    'SECURITY-REPORT-TEMPLATE.md',
    'RELEASE-REPORT-TEMPLATE.md'
)

foreach ($tpl in $expectedTemplates) {
    $tplPath = Join-Path $root "templates\$tpl"
    $tplOk = (Test-Path $tplPath) -and ((Get-Item $tplPath).Length -gt 0)
    Write-Check $tplOk "Template '$tpl' exists and is non-empty"
}

Write-Output "=== Summary: $failures failure(s) ==="
if ($failures -gt 0) {
    exit 1
}
exit 0
