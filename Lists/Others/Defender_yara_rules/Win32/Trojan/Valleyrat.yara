rule Trojan_Win32_Valleyrat_2147975348_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Valleyrat.MTSK!MTB"
        threat_id = "2147975348"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTSK: an internal category used to refer to some threats"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 55 08 03 55 fc 0f b6 02 0f b6 4d 10 33 c1 8b 55 14 03 55 fc 88 02 eb d6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Valleyrat_YBA_2147976165_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Valleyrat.YBA!MTB"
        threat_id = "2147976165"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {f3 0f 6f 00 66 0f 7f 84 24 ?? ?? ?? ?? 66 0f 6f 84 24 ?? ?? ?? ?? 66 0f ef 84 24 ?? ?? ?? ?? 66 0f 7f 84 24 ?? ?? ?? ?? 48 8b 84 24 ?? ?? ?? ?? 66 0f 6f 84 24 ?? ?? ?? ?? f3 0f 7f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Valleyrat_ZZ_2147977986_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Valleyrat.ZZ!MTB"
        threat_id = "2147977986"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "D$8hb4" ascii //weight: 1
        $x_1_2 = "codemark" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Valleyrat_ZA_2147977987_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Valleyrat.ZA!MTB"
        threat_id = "2147977987"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {72 5e d8 eb 32 8a f4 9a 3c f5 68 9a 19 a9 7e 25 93 ad 1e a2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Valleyrat_ZB_2147977988_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Valleyrat.ZB!MTB"
        threat_id = "2147977988"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 3b da 73 16 49 81}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Valleyrat_2147984685_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Valleyrat!atmn"
        threat_id = "2147984685"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Valleyrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "C:\\Windows\\syswow64\\ENCRASHREP.dll" wide //weight: 10
        $x_10_2 = ",Microsoft_VC80_CRT_manifest" wide //weight: 10
        $x_10_3 = "C:\\Windows\\syswow64\\regsvr32.exe" wide //weight: 10
        $x_2_4 = "dllhost.exe" wide //weight: 2
        $x_2_5 = "rundll32.exe" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

