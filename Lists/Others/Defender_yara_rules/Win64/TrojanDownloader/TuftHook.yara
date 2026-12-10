rule TrojanDownloader_Win64_TuftHook_AR_2147983994_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/TuftHook.AR!MTB"
        threat_id = "2147983994"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "TuftHook"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 c8 8b c1 03 44 24 24 8b c8 e8 ?? ?? ?? ?? 8b 4c 24 24 03 c8 8b c1}  //weight: 6, accuracy: Low
        $x_4_2 = {ff c0 89 04 24 8b 44 24 ?? 39 04 24 7d ?? 6b 44 24 04 ?? 6b 0c 24 07 03 c1 0f ba f0}  //weight: 4, accuracy: Low
        $x_8_3 = "/cdn/b9e5ff38/%d.bin" ascii //weight: 8
        $x_2_4 = "qwtool.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

