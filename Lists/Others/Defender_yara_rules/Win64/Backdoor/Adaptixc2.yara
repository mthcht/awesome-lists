rule Backdoor_Win64_Adaptixc2_AK_2147984338_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Adaptixc2.AK!MTB"
        threat_id = "2147984338"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Adaptixc2"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {57 56 53 48 83 ec 58 65 48 8b 04 25 30 00 00 00 48 8b 70 ?? 48 8b 1d ?? ?? ?? ?? 48 8b 3d 9d 2a 0e 00 eb ?? 0f 1f 00 48 39 c6 0f 84 ?? ?? ?? ?? b9 e8 03 00 00 ff d7}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

