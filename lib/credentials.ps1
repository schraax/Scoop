# Description: Credential lookup for authenticated download URLs.
#
# Credentials are resolved in this order for each hostname:
#   1. Windows Credential Manager  (target name: "scoop:<hostname>")
#   2. ~/.netrc  (or ~/_netrc on Windows as a fallback filename)
#
# Use `scoop credential` to manage entries in the Windows Credential Manager.

# --- Windows Credential Manager P/Invoke ---------------------------------

if (-not ('Scoop.CredentialManager' -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;

namespace Scoop {
    public static class CredentialManager {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDENTIAL {
            public uint   Flags;
            public uint   Type;
            public string TargetName;
            public string Comment;
            public long   LastWritten;
            public uint   CredentialBlobSize;
            public IntPtr CredentialBlob;
            public uint   Persist;
            public uint   AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias;
            public string UserName;
        }

        private const uint CRED_TYPE_GENERIC         = 1;
        private const uint CRED_PERSIST_LOCAL_MACHINE = 2;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredRead(string target, uint type, uint flags, out IntPtr ptr);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern void CredFree(IntPtr ptr);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredWrite(ref CREDENTIAL cred, uint flags);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredDelete(string target, uint type, uint flags);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredEnumerate(string filter, uint flags, out uint count, out IntPtr creds);

        /// <summary>Returns {username, password} or null if not found.</summary>
        public static string[] Read(string target) {
            IntPtr ptr;
            if (!CredRead(target, CRED_TYPE_GENERIC, 0, out ptr)) return null;
            try {
                var c = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));
                var pw = c.CredentialBlobSize > 0
                    ? Marshal.PtrToStringUni(c.CredentialBlob, (int)c.CredentialBlobSize / 2)
                    : string.Empty;
                return new[] { c.UserName ?? string.Empty, pw };
            } finally {
                CredFree(ptr);
            }
        }

        /// <summary>Stores or updates a Generic credential.</summary>
        public static bool Write(string target, string username, string password) {
            var blob  = System.Text.Encoding.Unicode.GetBytes(password ?? string.Empty);
            var blobPtr = Marshal.AllocHGlobal(blob.Length);
            try {
                Marshal.Copy(blob, 0, blobPtr, blob.Length);
                var c = new CREDENTIAL {
                    Type               = CRED_TYPE_GENERIC,
                    TargetName         = target,
                    UserName           = username,
                    CredentialBlobSize = (uint)blob.Length,
                    CredentialBlob     = blobPtr,
                    Persist            = CRED_PERSIST_LOCAL_MACHINE
                };
                return CredWrite(ref c, 0);
            } finally {
                Marshal.FreeHGlobal(blobPtr);
            }
        }

        /// <summary>Removes a Generic credential. Returns false if it did not exist.</summary>
        public static bool Delete(string target) {
            return CredDelete(target, CRED_TYPE_GENERIC, 0);
        }

        /// <summary>Returns all target names matching the given prefix filter (e.g. "scoop:*").</summary>
        public static string[] Enumerate(string filter) {
            uint count; IntPtr ptr;
            if (!CredEnumerate(filter, 0, out count, out ptr)) return new string[0];
            try {
                var names = new string[count];
                for (uint i = 0; i < count; i++) {
                    var credPtr = Marshal.ReadIntPtr(ptr, (int)i * IntPtr.Size);
                    var c = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
                    names[i] = c.TargetName;
                }
                return names;
            } finally {
                CredFree(ptr);
            }
        }
    }
}
'@
}

# --- Target name convention ----------------------------------------------

function script:vault_target([string]$Hostname) { "scoop:$Hostname" }

# --- Windows Credential Manager helpers ----------------------------------

function Get-ScoopWindowsCredential([string]$Hostname) {
    try {
        $pair = [Scoop.CredentialManager]::Read((vault_target $Hostname))
        if ($null -eq $pair) { return $null }
        return [pscustomobject]@{ Username = $pair[0]; Password = $pair[1] }
    } catch {
        return $null
    }
}

function Set-ScoopWindowsCredential([string]$Hostname, [string]$Username, [string]$Password) {
    [Scoop.CredentialManager]::Write((vault_target $Hostname), $Username, $Password) | Out-Null
}

function Remove-ScoopWindowsCredential([string]$Hostname) {
    [Scoop.CredentialManager]::Delete((vault_target $Hostname))
}

function Get-AllScoopWindowsCredentials {
    try {
        [Scoop.CredentialManager]::Enumerate('scoop:*') |
            Where-Object { $_ -match '^scoop:(.+)$' } |
            ForEach-Object { $Matches[1] }
    } catch {
        @()
    }
}

# --- .netrc parser -------------------------------------------------------

function Get-ScoopNetrcCredential([string]$Hostname) {
    $paths = @(
        (Join-Path $HOME '.netrc'),
        (Join-Path $HOME '_netrc')    # Windows curl convention
    )

    $netrc = $paths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $netrc) { return $null }

    $content  = Get-Content $netrc -Raw -ErrorAction SilentlyContinue
    if (-not $content) { return $null }

    # Normalise to a single token stream (handles both inline and multi-line formats)
    $tokens = $content -split '\s+'

    $i = 0
    while ($i -lt $tokens.Count) {
        if ($tokens[$i] -eq 'machine' -and ($i + 1) -lt $tokens.Count) {
            $machine  = $tokens[$i + 1]
            $login    = $null
            $password = $null
            $i += 2

            while ($i -lt $tokens.Count -and $tokens[$i] -ne 'machine' -and $tokens[$i] -ne 'default') {
                switch ($tokens[$i]) {
                    'login'    { $login    = $tokens[$i + 1]; $i += 2 }
                    'password' { $password = $tokens[$i + 1]; $i += 2 }
                    'account'  { $i += 2 }   # skip unsupported keyword
                    default    { $i++ }
                }
            }

            if ($machine -eq $Hostname -and $null -ne $login) {
                return [pscustomobject]@{ Username = $login; Password = ($password ?? '') }
            }
        } else {
            $i++
        }
    }

    return $null
}

# --- Public entry point --------------------------------------------------

function Get-DownloadCredential {
    <#
    .SYNOPSIS
        Returns stored credentials for the given URI's hostname, or $null.
    .DESCRIPTION
        Checks the Windows Credential Manager first, then ~/.netrc.
        The returned object has Username and Password string properties.
    #>
    param([Parameter(Mandatory)][System.Uri]$Uri)

    $hostname = $Uri.Host
    $cred = Get-ScoopWindowsCredential $hostname
    if ($cred) { return $cred }
    return Get-ScoopNetrcCredential $hostname
}
