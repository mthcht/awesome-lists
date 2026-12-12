rule Trojan_Win32_NEMESIIS_2147984127_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NEMESIIS!atmn"
        threat_id = "2147984127"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NEMESIIS"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/c (certutil.exe" wide //weight: 10
        $x_10_3 = "-urlcache" wide //weight: 10
        $x_10_4 = "-split" wide //weight: 10
        $x_10_5 = "://132.243.175.158:8008/FinalNimAgent.exe" wide //weight: 10
        $x_10_6 = "$temp\\iis2.exe" wide //weight: 10
        $x_10_7 = "start" wide //weight: 10
        $x_10_8 = "%TEMP%\\e" wide //weight: 10
        $x_10_9 = "echo" wide //weight: 10
        $x_10_10 = "NEMESIIS-END>>%TEMP%\\o" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NEMESIIS_2147984127_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NEMESIIS!atmn"
        threat_id = "2147984127"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NEMESIIS"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "$b=New-Object" wide //weight: 10
        $x_10_2 = "Net.WebClient" wide //weight: 10
        $x_10_3 = "b.Proxy=null" wide //weight: 10
        $x_10_4 = "://45.39.198.18:8081/install.ps1" wide //weight: 10
        $x_10_5 = "[Text.Encoding]::" wide //weight: 10
        $x_10_6 = "UTF8.GetString(" wide //weight: 10
        $x_10_7 = "b.DownloadData(" wide //weight: 10
        $x_10_8 = "([scriptblock]::Create($t))" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

