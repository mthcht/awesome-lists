rule Trojan_Win32_Artex_C_2147984571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Artex.C!MTB"
        threat_id = "2147984571"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Artex"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[Reflection.Assembly]::Load($" wide //weight: 1
        $x_1_2 = "IO.File]::ReadAllText" wide //weight: 1
        $x_1_3 = ".Invoke(" wide //weight: 1
        $x_1_4 = "-bxor" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

