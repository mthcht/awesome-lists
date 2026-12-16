rule Trojan_Win64_NeedleStealer_SB_2147984431_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NeedleStealer.SB!MTB"
        threat_id = "2147984431"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NeedleStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "--needle-wallet-dbg-watch" ascii //weight: 1
        $x_1_2 = "cfg.json" ascii //weight: 1
        $x_1_3 = "wait_for_browser_close enabled" ascii //weight: 1
        $x_1_4 = "Loading wallet resources (expecting %d files)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

