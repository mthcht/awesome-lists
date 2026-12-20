rule Trojan_Win64_NeedleHDRAT_BA_2147984855_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NeedleHDRAT.BA!MTB"
        threat_id = "2147984855"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NeedleHDRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "NDL_INJECTED" ascii //weight: 5
        $x_4_2 = "encrypted_key" ascii //weight: 4
        $x_4_3 = ".elloryai." ascii //weight: 4
        $x_2_4 = "/bot%s/%s" ascii //weight: 2
        $x_1_5 = "hidden_browser" ascii //weight: 1
        $x_1_6 = ".lock" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

