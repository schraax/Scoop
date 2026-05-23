# Usage: scoop credential <subcommand> [hostname] [username]
# Summary: Manage download credentials in the Windows Credential Manager
# Help:
# Scoop can inject HTTP Basic auth credentials when downloading from servers
# that require authentication (e.g. an internal Artifactory instance).
# Credentials are stored in the Windows Credential Manager under the target
# name "scoop:<hostname>" and are never written to disk in plain text.
#
# As an alternative to the Credential Manager, credentials can also be
# stored in a ~/.netrc file using the standard netrc format.
#
# Subcommands:
#
#   add <hostname> <username>
#       Store or update credentials for the given hostname.
#       The password is read interactively and does not appear on screen.
#
#       Examples:
#           scoop credential add artifactory.example.com svc-scoop
#           scoop credential add nexus.corp.local myuser
#
#   rm <hostname>
#       Remove stored credentials for the given hostname.
#
#       Example:
#           scoop credential rm artifactory.example.com
#
#   list
#       List all hostnames for which credentials are stored.
#
#   netrc
#       Show the expected path and format for a ~/.netrc file.

param($subcommand, $hostname, $username)

. "$PSScriptRoot\..\lib\core.ps1"
. "$PSScriptRoot\..\lib\credentials.ps1"

function cred_usage { my_usage; exit 1 }

switch ($subcommand) {
    'add' {
        if (!$hostname -or !$username) {
            error 'Usage: scoop credential add <hostname> <username>'
            cred_usage
        }

        $securePassword = Read-Host -Prompt "Password for $username@$hostname" -AsSecureString
        $password = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword))

        Set-ScoopWindowsCredential -Hostname $hostname -Username $username -Password $password

        # Clear the plain-text password from memory as soon as possible
        $password = $null
        [GC]::Collect()

        Write-Host "Credentials for '$hostname' saved to the Windows Credential Manager." -ForegroundColor Green
        Write-Host "Target name: scoop:$hostname"
    }

    'rm' {
        if (!$hostname) {
            error 'Usage: scoop credential rm <hostname>'
            cred_usage
        }
        $removed = Remove-ScoopWindowsCredential -Hostname $hostname
        if ($removed) {
            Write-Host "Credentials for '$hostname' removed." -ForegroundColor Green
        } else {
            warn "No credentials found for '$hostname'."
        }
    }

    'list' {
        $hosts = Get-AllScoopWindowsCredentials
        if ($hosts.Count -eq 0) {
            Write-Host 'No Scoop credentials stored in the Windows Credential Manager.'
            Write-Host "Use 'scoop credential add <hostname> <username>' to add one."
        } else {
            Write-Host 'Credentials stored in the Windows Credential Manager:'
            $hosts | ForEach-Object { Write-Host "  $_" }
        }
    }

    'netrc' {
        $paths = @(
            (Join-Path $HOME '.netrc'),
            (Join-Path $HOME '_netrc')
        )
        $existing = $paths | Where-Object { Test-Path $_ } | Select-Object -First 1

        Write-Host '.netrc credential file'
        Write-Host '----------------------'
        if ($existing) {
            Write-Host "Found: $existing" -ForegroundColor Green
        } else {
            Write-Host "Not found. Create one at: $($paths[0])"
        }
        Write-Host ''
        Write-Host 'Expected format:'
        Write-Host '  machine <hostname> login <username> password <password>'
        Write-Host ''
        Write-Host 'Example:'
        Write-Host '  machine artifactory.example.com login svc-scoop password s3cr3t'
        Write-Host ''
        Write-Host 'Note: Windows Credential Manager is preferred because the'
        Write-Host '      password is encrypted. The .netrc file is plain text.'
    }

    { $_ -in @($null, '', '--help') } {
        my_usage
    }

    default {
        error "Unknown subcommand '$subcommand'. Run 'scoop credential --help' for usage."
        exit 1
    }
}
