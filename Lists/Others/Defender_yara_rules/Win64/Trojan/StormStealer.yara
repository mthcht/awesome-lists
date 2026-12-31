rule Trojan_Win64_StormStealer_BV_2147985714_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/StormStealer.BV!MTB"
        threat_id = "2147985714"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "StormStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "HookedCreateFileA: intercept self-open" ascii //weight: 5
        $x_5_2 = "=== PE-Loader start" ascii //weight: 5
        $x_5_3 = "_loadPE: entry @" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

