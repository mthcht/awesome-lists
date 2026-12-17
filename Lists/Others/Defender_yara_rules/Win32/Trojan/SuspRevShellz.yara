rule Trojan_Win32_SuspRevShellz_AG_2147984561_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AG!MTB"
        threat_id = "2147984561"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = ";foreach($" wide //weight: 1
        $x_1_2 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 [0-60] 24 00}  //weight: 1, accuracy: Low
        $x_1_3 = " Net.Sockets.TcpClient;$" wide //weight: 1
        $x_1_4 = ".ConnectAsync" wide //weight: 1
        $x_1_5 = ".Connected);$" wide //weight: 1
        $x_1_6 = "-join" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AK_2147984562_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AK!MTB"
        threat_id = "2147984562"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 [0-60] 24 00}  //weight: 1, accuracy: Low
        $x_1_2 = "='+$" wide //weight: 1
        $x_1_3 = "-Headers" wide //weight: 1
        $x_1_4 = "http" wide //weight: 1
        $x_1_5 = "/oauth2/token?" wide //weight: 1
        $x_1_6 = "@{Metadata=" wide //weight: 1
        $x_1_7 = ".Substring(" wide //weight: 1
        $x_1_8 = "$env:TEMP" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AL_2147984563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AL!MTB"
        threat_id = "2147984563"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 [0-60] 24 00}  //weight: 1, accuracy: Low
        $x_1_2 = "(gci env:|?{$_." wide //weight: 1
        $x_1_3 = "|%{$o+=$_.Name+' '+$_." wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AM_2147984564_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AM!MTB"
        threat_id = "2147984564"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 [0-60] 24 00}  //weight: 1, accuracy: Low
        $x_1_2 = "[Convert]::FromBase64String" wide //weight: 1
        $x_1_3 = "::WriteAllBytes($" wide //weight: 1
        $x_1_4 = ";sqlcmd " wide //weight: 1
        $x_1_5 = "c=curl.exe" wide //weight: 1
        $x_1_6 = ".sql';$" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AN_2147984565_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AN!MTB"
        threat_id = "2147984565"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell" wide //weight: 1
        $x_1_2 = "curl" wide //weight: 1
        $x_1_3 = "Metadata" wide //weight: 1
        $x_1_4 = "oauth2/token" wide //weight: 1
        $x_1_5 = "gc $env:TEMP" wide //weight: 1
        $x_1_6 = ".Substring" wide //weight: 1
        $x_1_7 = "http" wide //weight: 1
        $x_1_8 = ".access_token" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AO_2147984566_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AO!MTB"
        threat_id = "2147984566"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell" wide //weight: 1
        $x_1_2 = "[IO.File]::WriteAllText(" wide //weight: 1
        $x_1_3 = "sql.b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AP_2147984567_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AP!MTB"
        threat_id = "2147984567"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 [0-60] 24 00}  //weight: 1, accuracy: Low
        $x_1_2 = ";foreach($" wide //weight: 1
        $x_1_3 = "whoami" wide //weight: 1
        $x_1_4 = " -Append" wide //weight: 1
        $x_1_5 = "='+$" wide //weight: 1
        $x_1_6 = "Get-ChildItem $" wide //weight: 1
        $x_1_7 = ").Count;($" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AQ_2147984568_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AQ!MTB"
        threat_id = "2147984568"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "curl" wide //weight: 1
        $x_1_2 = "http" wide //weight: 1
        $x_1_3 = "certutil" wide //weight: 1
        $x_1_4 = "2>&1 & " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AR_2147984569_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AR!MTB"
        threat_id = "2147984569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {68 00 74 00 74 00 70 00 3a 00 2f 00 2f 00 90 00 02 00 06 00 2e 00 90 00 02 00 06 00 2e 00 90 00 02 00 06 00 2e 00 90 00 02 00 06 00 2f 00 90 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = "-Headers $" wide //weight: 1
        $x_1_3 = "Invoke-WebRequest" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspRevShellz_AU_2147984570_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspRevShellz.AU!MTB"
        threat_id = "2147984570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspRevShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "[Reflection.Assembly]::Load($" wide //weight: 1
        $x_1_2 = "[IO.File]::ReadAllBytes" wide //weight: 1
        $x_1_3 = ".Invoke($" wide //weight: 1
        $x_1_4 = ".exe'); $" wide //weight: 1
        $x_1_5 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 [0-32] 24 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

