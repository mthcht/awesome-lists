rule Trojan_Win64_Inoci_PAHL_2147970240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Inoci.PAHL!MTB"
        threat_id = "2147970240"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Inoci"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8b d5 d3 ea 0f b6 d2 41 8b de d3 eb 0f b6 db 32 d3 42 0f b6 04 3e 8b f8 32 c2 42 88 04 3e 44 03 f7 41 ff c7 eb}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Inoci_MK_2147983392_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Inoci.MK!MTB"
        threat_id = "2147983392"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Inoci"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 0f b6 84 10 ?? ?? ?? ?? 34 5a 0f b6 c8 66 41 89 8c 50 ?? ?? ?? ?? 48 ff c2 41 80 bc 10}  //weight: 20, accuracy: Low
        $x_10_2 = "cookies.sqlite" wide //weight: 10
        $x_5_3 = "Login Data" wide //weight: 5
        $x_3_4 = "Google\\Chrome\\User Data" wide //weight: 3
        $x_2_5 = "Opera Software\\Opera Stable" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

