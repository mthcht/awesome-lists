rule Trojan_Win32_SuspWebShellz_AA_2147982229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.AA!MTB"
        threat_id = "2147982229"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[Convert]::ToBase64String(" wide //weight: 1
        $x_1_2 = "[IO.File]::ReadAllBytes($" wide //weight: 1
        $x_1_3 = "[IO.File]::WriteAllText" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_AB_2147982230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.AB!MTB"
        threat_id = "2147982230"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[convert]::tobase64string([io.file]::readallbytes(" wide //weight: 1
        $x_1_2 = ".xml" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_AC_2147983393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.AC!MTB"
        threat_id = "2147983393"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "certutil" wide //weight: 1
        $x_1_2 = "-decode" wide //weight: 1
        $x_1_3 = ".b64" wide //weight: 1
        $x_1_4 = ".aspx" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_D_2147984072_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.D!MTB"
        threat_id = "2147984072"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "31"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 10, accuracy: High
        $x_10_2 = " /c" wide //weight: 10
        $x_10_3 = "& echo NEMESIIS" wide //weight: 10
        $x_1_4 = "powershell" wide //weight: 1
        $x_1_5 = "whoami" wide //weight: 1
        $x_1_6 = "hostname" wide //weight: 1
        $x_1_7 = "curl" wide //weight: 1
        $x_1_8 = "ipconfig" wide //weight: 1
        $x_1_9 = "certutil" wide //weight: 1
        $x_1_10 = "systeminfo" wide //weight: 1
        $x_1_11 = "sqlcmd" wide //weight: 1
        $x_1_12 = "schtasks" wide //weight: 1
        $x_1_13 = "wscript" wide //weight: 1
        $x_1_14 = "findstr" wide //weight: 1
        $x_1_15 = "tasklist" wide //weight: 1
        $x_1_16 = "sc query" wide //weight: 1
        $x_1_17 = "wmic " wide //weight: 1
        $x_1_18 = "net " wide //weight: 1
        $x_1_19 = "type " wide //weight: 1
        $x_1_20 = "ping " wide //weight: 1
        $x_1_21 = "cacls " wide //weight: 1
        $x_1_22 = "reg " wide //weight: 1
        $x_1_23 = "del " wide //weight: 1
        $x_1_24 = "ren " wide //weight: 1
        $x_1_25 = "dir " wide //weight: 1
        $x_1_26 = "for " wide //weight: 1
        $x_1_27 = "C:\\inetpub\\wwwroot" wide //weight: 1
        $x_1_28 = " 2> %TEMP%\\" wide //weight: 1
        $x_1_29 = " 2> C:\\" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 21 of ($x_1_*))) or
            ((2 of ($x_10_*) and 11 of ($x_1_*))) or
            ((3 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_SuspWebShellz_CCB_2147984139_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCB!MTB"
        threat_id = "2147984139"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "echo " wide //weight: 1
        $x_1_2 = ".b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCB_2147984139_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCB!MTB"
        threat_id = "2147984139"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "certutil -decode" wide //weight: 1
        $x_1_2 = ".b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

