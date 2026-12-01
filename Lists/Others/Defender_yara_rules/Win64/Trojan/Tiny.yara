rule Trojan_Win64_Tiny_AV_2147983031_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Tiny.AV!MTB"
        threat_id = "2147983031"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Tiny"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Local\\RuntimeBrokerTiny" ascii //weight: 5
        $x_3_2 = "TINY_SLOT" ascii //weight: 3
        $x_3_3 = "LIVE_SLOT" ascii //weight: 3
        $x_3_4 = "STOP_SLOT" ascii //weight: 3
        $x_2_5 = "URLDownloadToFileA" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

