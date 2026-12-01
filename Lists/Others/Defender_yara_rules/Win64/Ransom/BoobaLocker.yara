rule Ransom_Win64_BoobaLocker_MK_2147983046_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/BoobaLocker.MK!MTB"
        threat_id = "2147983046"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "BoobaLocker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0f b6 41 0b 30 43 0e 0f b6 43 0e 88 44 24 22 0f b6 41 0a 48 83 c1 10 30 43 0f 0f b6 43 0f 88 44 24 23 8b 44 24 28 ff c0 48 89 4c 24 30 0f b6 4c 24 24 89 44 24 28 83 f8 0e 0f 82}  //weight: 5, accuracy: High
        $x_2_2 = "/booba_log.log" ascii //weight: 2
        $x_1_3 = "DeleteSnapshots" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

