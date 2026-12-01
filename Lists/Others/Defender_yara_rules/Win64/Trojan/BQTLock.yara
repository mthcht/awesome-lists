rule Trojan_Win64_BQTLock_HT_2147983045_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/BQTLock.HT!MTB"
        threat_id = "2147983045"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "BQTLock"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Temp\\bqt_screenshot" ascii //weight: 1
        $x_1_2 = "QTLock Bot" ascii //weight: 1
        $x_1_3 = "system has been infected" ascii //weight: 1
        $x_1_4 = "Attempting process hollowing" ascii //weight: 1
        $x_1_5 = "defender.exe" ascii //weight: 1
        $x_1_6 = "Password Stealing" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

