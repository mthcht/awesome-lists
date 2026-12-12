rule Trojan_Win32_Njrat_RPF_2147840060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Njrat.RPF!MTB"
        threat_id = "2147840060"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Njrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_AUTOITHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "INETGET" wide //weight: 1
        $x_1_2 = "ipmasheen.xyz" wide //weight: 1
        $x_1_3 = "fghlkdhgso468.php" wide //weight: 1
        $x_1_4 = ".exe\" )" wide //weight: 1
        $x_1_5 = "INET_DOWNLOADWAIT" wide //weight: 1
        $x_1_6 = "INET_FORCERELOAD" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Njrat_2147983093_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Njrat!atmn"
        threat_id = "2147983093"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Njrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "netsh" wide //weight: 10
        $x_10_2 = "firewall" wide //weight: 10
        $x_10_3 = "allowedprogram" wide //weight: 10
        $x_10_4 = "\\AppData\\Roaming\\Svchositip.bat" wide //weight: 10
        $x_10_5 = "ENABLE" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Njrat_2147983093_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Njrat!atmn"
        threat_id = "2147983093"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Njrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/sc onstart" wide //weight: 10
        $x_10_4 = "/mo 1" wide //weight: 10
        $x_10_5 = "/tn nyan" wide //weight: 10
        $x_10_6 = {2f 00 74 00 72 00 20 00 [0-28] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 43 00 6c 00 69 00 65 00 6e 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

