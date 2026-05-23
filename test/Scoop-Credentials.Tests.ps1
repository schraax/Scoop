BeforeAll {
    . "$PSScriptRoot\Scoop-TestLib.ps1"
    . "$PSScriptRoot\..\lib\core.ps1"
    . "$PSScriptRoot\..\lib\credentials.ps1"
}

Describe 'Get-ScoopNetrcCredential' -Tag 'Scoop' {
    Context 'when no netrc file exists' {
        BeforeAll {
            Mock Test-Path { $false }
        }

        It 'returns null' {
            Get-ScoopNetrcCredential -Hostname 'example.com' | Should -BeNullOrEmpty
        }
    }

    Context 'inline single-line format' {
        BeforeAll {
            Mock Test-Path { $true }
            Mock Get-Content { 'machine example.com login alice password s3cret' }
        }

        It 'returns username and password for a matching host' {
            $cred = Get-ScoopNetrcCredential -Hostname 'example.com'
            $cred.Username | Should -Be 'alice'
            $cred.Password | Should -Be 's3cret'
        }

        It 'returns null when the host does not match' {
            Get-ScoopNetrcCredential -Hostname 'other.example.com' | Should -BeNullOrEmpty
        }
    }

    Context 'multi-line entry format' {
        BeforeAll {
            Mock Test-Path { $true }
            Mock Get-Content {
                @'
machine example.com
login alice
password s3cret
'@
            }
        }

        It 'parses a multi-line netrc entry' {
            $cred = Get-ScoopNetrcCredential -Hostname 'example.com'
            $cred.Username | Should -Be 'alice'
            $cred.Password | Should -Be 's3cret'
        }
    }

    Context 'multiple machines in the file' {
        BeforeAll {
            Mock Test-Path { $true }
            Mock Get-Content {
                @'
machine first.example.com login user1 password pass1
machine second.example.com login user2 password pass2
'@
            }
        }

        It 'returns credentials for the first host' {
            $cred = Get-ScoopNetrcCredential -Hostname 'first.example.com'
            $cred.Username | Should -Be 'user1'
            $cred.Password | Should -Be 'pass1'
        }

        It 'returns credentials for the second host' {
            $cred = Get-ScoopNetrcCredential -Hostname 'second.example.com'
            $cred.Username | Should -Be 'user2'
            $cred.Password | Should -Be 'pass2'
        }
    }

    Context 'account keyword (unsupported)' {
        BeforeAll {
            Mock Test-Path { $true }
            Mock Get-Content { 'machine example.com login alice account ignored password s3cret' }
        }

        It 'skips the account keyword and still parses login and password' {
            $cred = Get-ScoopNetrcCredential -Hostname 'example.com'
            $cred.Username | Should -Be 'alice'
            $cred.Password | Should -Be 's3cret'
        }
    }

    Context 'entry with no password field' {
        BeforeAll {
            Mock Test-Path { $true }
            Mock Get-Content { 'machine example.com login alice' }
        }

        It 'returns the credential with an empty password' {
            $cred = Get-ScoopNetrcCredential -Hostname 'example.com'
            $cred.Username | Should -Be 'alice'
            $cred.Password | Should -Be ''
        }
    }

    Context '_netrc fallback filename' {
        BeforeAll {
            # Simulate only _netrc existing (not .netrc)
            Mock Test-Path { $false }
            Mock Test-Path { $true } -ParameterFilter { $Path -match '_netrc$' }
            Mock Get-Content { 'machine example.com login bob password hunter2' }
        }

        It 'reads credentials from _netrc when .netrc is absent' {
            $cred = Get-ScoopNetrcCredential -Hostname 'example.com'
            $cred.Username | Should -Be 'bob'
            $cred.Password | Should -Be 'hunter2'
        }
    }
}

Describe 'Get-ScoopWindowsCredential' -Tag 'Scoop' {
    It 'returns null when the credential does not exist in the vault' {
        # On Windows: queries a credential that cannot exist.
        # On Linux/macOS: the P/Invoke throws; the try/catch swallows it and returns null.
        Get-ScoopWindowsCredential -Hostname 'scoop-pester-nonexistent.invalid' | Should -BeNullOrEmpty
    }
}

Describe 'Get-AllScoopWindowsCredentials' -Tag 'Scoop' {
    It 'does not throw when the vault is unavailable' {
        # On Linux/macOS the P/Invoke throws; the try/catch must swallow it gracefully.
        { Get-AllScoopWindowsCredentials } | Should -Not -Throw
    }
}

Describe 'Windows Credential Manager integration' -Tag 'Windows' {
    BeforeAll {
        $testHost = 'scoop-pester-test.invalid'
    }

    AfterEach {
        Remove-ScoopWindowsCredential -Hostname $testHost | Out-Null
    }

    It 'stores and retrieves a credential' {
        Set-ScoopWindowsCredential -Hostname $testHost -Username 'alice' -Password 'p@ss1'
        $cred = Get-ScoopWindowsCredential -Hostname $testHost
        $cred.Username | Should -Be 'alice'
        $cred.Password | Should -Be 'p@ss1'
    }

    It 'overwrites an existing credential' {
        Set-ScoopWindowsCredential -Hostname $testHost -Username 'alice' -Password 'old'
        Set-ScoopWindowsCredential -Hostname $testHost -Username 'alice' -Password 'new'
        $cred = Get-ScoopWindowsCredential -Hostname $testHost
        $cred.Password | Should -Be 'new'
    }

    It 'Remove-ScoopWindowsCredential returns true and the credential is gone' {
        Set-ScoopWindowsCredential -Hostname $testHost -Username 'alice' -Password 'p@ss1'
        $removed = Remove-ScoopWindowsCredential -Hostname $testHost
        $removed | Should -BeTrue
        Get-ScoopWindowsCredential -Hostname $testHost | Should -BeNullOrEmpty
    }

    It 'Remove-ScoopWindowsCredential returns false when credential does not exist' {
        Remove-ScoopWindowsCredential -Hostname $testHost | Should -BeFalse
    }
}

Describe 'Get-AllScoopWindowsCredentials integration' -Tag 'Windows' {
    BeforeAll {
        $testHosts = @('scoop-pester-list-a.invalid', 'scoop-pester-list-b.invalid')
        foreach ($h in $testHosts) {
            Set-ScoopWindowsCredential -Hostname $h -Username 'u' -Password 'p'
        }
    }

    AfterAll {
        foreach ($h in $testHosts) {
            Remove-ScoopWindowsCredential -Hostname $h | Out-Null
        }
    }

    It 'lists the hostnames of all stored scoop credentials' {
        $list = Get-AllScoopWindowsCredentials
        foreach ($h in $testHosts) {
            $list | Should -Contain $h
        }
    }

    It 'does not include the scoop: prefix in returned hostnames' {
        $list = Get-AllScoopWindowsCredentials
        $list | Where-Object { $_ -match '^scoop:' } | Should -BeNullOrEmpty
    }
}

Describe 'Get-DownloadCredential' -Tag 'Scoop' {
    Context 'Windows Credential Manager takes priority' {
        BeforeAll {
            $vaultCred = [pscustomobject]@{ Username = 'vaultuser'; Password = 'vaultpass' }
            Mock Get-ScoopWindowsCredential { $vaultCred }
            Mock Get-ScoopNetrcCredential { [pscustomobject]@{ Username = 'netrcuser'; Password = 'netrcpass' } }
        }

        It 'returns the vault credential when both sources have a match' {
            $cred = Get-DownloadCredential -Uri ([System.Uri]'https://example.com/file.exe')
            $cred.Username | Should -Be 'vaultuser'
        }

        It 'does not call Get-ScoopNetrcCredential when vault succeeds' {
            Get-DownloadCredential -Uri ([System.Uri]'https://example.com/file.exe') | Out-Null
            Should -Not -Invoke Get-ScoopNetrcCredential
        }
    }

    Context 'falls back to .netrc when vault returns null' {
        BeforeAll {
            Mock Get-ScoopWindowsCredential { $null }
            Mock Get-ScoopNetrcCredential { [pscustomobject]@{ Username = 'netrcuser'; Password = 'netrcpass' } }
        }

        It 'returns the netrc credential' {
            $cred = Get-DownloadCredential -Uri ([System.Uri]'https://example.com/file.exe')
            $cred.Username | Should -Be 'netrcuser'
        }
    }

    Context 'returns null when no credentials are found anywhere' {
        BeforeAll {
            Mock Get-ScoopWindowsCredential { $null }
            Mock Get-ScoopNetrcCredential { $null }
        }

        It 'returns null' {
            Get-DownloadCredential -Uri ([System.Uri]'https://example.com/file.exe') | Should -BeNullOrEmpty
        }
    }

    It 'passes the hostname extracted from the URI to both lookups' {
        Mock Get-ScoopWindowsCredential { $null }
        Mock Get-ScoopNetrcCredential { $null }

        Get-DownloadCredential -Uri ([System.Uri]'https://internal.corp.local/dist/tool.exe') | Out-Null

        Should -Invoke Get-ScoopWindowsCredential -Times 1 -ParameterFilter { $Hostname -eq 'internal.corp.local' }
        Should -Invoke Get-ScoopNetrcCredential   -Times 1 -ParameterFilter { $Hostname -eq 'internal.corp.local' }
    }
}
