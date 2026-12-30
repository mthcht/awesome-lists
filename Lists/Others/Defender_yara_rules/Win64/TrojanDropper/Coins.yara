rule TrojanDropper_Win64_Coins_A_2147985658_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDropper:Win64/Coins.A!MTB"
        threat_id = "2147985658"
        type = "TrojanDropper"
        platform = "Win64: Windows 64-bit platform"
        family = "Coins"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "main.decryptPayload" ascii //weight: 40
        $x_30_2 = "main.installToAppData" ascii //weight: 30
        $x_20_3 = "main.registerViaRegistry" ascii //weight: 20
        $x_10_4 = "main.executeApp" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

