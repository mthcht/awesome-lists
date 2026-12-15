rule Backdoor_Win64_Halcora_A_2147984240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Halcora.A"
        threat_id = "2147984240"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Halcora"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {b9 10 27 00 00 31 d2 48 f7 f1 8d 82 88 13 00 00 66 b9 e8 03 31 d2 66 f7 f1 0f b7 c8 0f b7 c2 69 d0 40 42 0f 00}  //weight: 1, accuracy: High
        $x_1_2 = {41 bd 05 15 00 00 41 b0 5a 45 84 c0 74 23 45 0f b6 c8 41 80 c0 bf 45 8d 51 20 41 80 f8 1a 45 0f 43 d1 45 6b ed 21 45 01 d5 44 8a 02 48 ff c2 eb d8 48 8b 94 24 ?? ?? ?? ?? 0f b7 0c 4a}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

