rule Trojan_Win64_NeedleHDRat_AN_2147984869_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NeedleHDRat.AN!MTB"
        threat_id = "2147984869"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NeedleHDRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "desk switch hidden" ascii //weight: 1
        $x_1_2 = "run skip admin task" ascii //weight: 1
        $x_1_3 = "DeviceSync\\ndsdkbak.dat" ascii //weight: 1
        $x_1_4 = "ndside.dat" ascii //weight: 1
        $x_1_5 = "DeviceSync\\kill.flag" ascii //weight: 1
        $x_1_6 = "DeviceSync\\parked.flg" ascii //weight: 1
        $x_1_7 = "DeviceSync\\hidden.flg" ascii //weight: 1
        $x_1_8 = "DeviceSync\\ndsig.dat" ascii //weight: 1
        $x_1_9 = "stealth on" ascii //weight: 1
        $x_1_10 = "stealth off" ascii //weight: 1
        $x_1_11 = "node.elloryai.com" ascii //weight: 1
        $x_1_12 = ".lock" ascii //weight: 1
        $x_1_13 = "Shut Down" ascii //weight: 1
        $x_1_14 = "UpdateOrchestrator\\Reboot" ascii //weight: 1
        $x_1_15 = "schtasks /Change /TN" ascii //weight: 1
        $x_1_16 = "host extract start" ascii //weight: 1
        $x_1_17 = "selfdel ok (disposition)" ascii //weight: 1
        $x_1_18 = "fg heal exe bak" ascii //weight: 1
        $x_1_19 = "fg heal exe orig" ascii //weight: 1
        $x_1_20 = "hdrs wiped" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_NeedleHDRat_AD_2147984877_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NeedleHDRat.AD!MTB"
        threat_id = "2147984877"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NeedleHDRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%04d-%02d-%02dT%02d:%02d:%02dZ" ascii //weight: 1
        $x_1_2 = "DeviceSync\\kill.flag" ascii //weight: 1
        $x_1_3 = "pwkeys.bin" ascii //weight: 1
        $x_1_4 = "node.elloryai.com" ascii //weight: 1
        $x_1_5 = "support@lastpass.com" ascii //weight: 1
        $x_1_6 = "\"type\":\"agent_log\",\"level\":\"info\",\"message\":\"%s\",\"ts_ms\":%llu" ascii //weight: 1
        $x_1_7 = "collector.log" ascii //weight: 1
        $x_1_8 = "UpdateOrchestrator\\Reboot_AC" ascii //weight: 1
        $x_1_9 = "UpdateOrchestrator\\Reboot_Battery" ascii //weight: 1
        $x_1_10 = "hdesk close shutdown" ascii //weight: 1
        $x_1_11 = "host extracted" ascii //weight: 1
        $x_1_12 = "selfdel ok (rename+del)" ascii //weight: 1
        $x_1_13 = "selfdel ok (renamed)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

