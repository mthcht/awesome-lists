rule Trojan_Win32_OxLoader_PA_2147983822_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/OxLoader.PA!MTB"
        threat_id = "2147983822"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "OxLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "fl studio pro.exe" wide //weight: 1
        $x_1_2 = "office activator.exe" wide //weight: 1
        $x_1_3 = "capcut pro activator.exe" wide //weight: 1
        $x_4_4 = "set XG=n\\&&set N8C=\\Software\\Mic&&set N5bM=r&&set 7Xg4=RunOnce /t REG_SZ /f" wide //weight: 4
        $x_4_5 = "set hjaB=re&&set wj= add&&set G7E=rentVersio&&set 3uc=rosoft\\Windows\\Cu&&set NF= HKCU&&set fD6k=g&&call set ku8m" wide //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

