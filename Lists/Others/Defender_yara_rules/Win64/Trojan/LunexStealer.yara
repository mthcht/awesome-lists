rule Trojan_Win64_LunexStealer_MK_2147982109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/LunexStealer.MK!MTB"
        threat_id = "2147982109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "LunexStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[*] === lunex debug log %04u-%02u-%02u %02u:%02u:%02u ===" ascii //weight: 10
        $x_5_2 = "%%LOCALAPPDATA%%\\lunex\\logs.txt" ascii //weight: 5
        $x_3_3 = "[*] Closing browsers for data dump..." ascii //weight: 3
        $x_2_4 = "[*] Wallets: uploaded %d archive(s)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_LunexStealer_AL_2147984714_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/LunexStealer.AL!MTB"
        threat_id = "2147984714"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "LunexStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 4d 10 48 8b 45 10 48 89 45 f0 48 8b 00 48 b9 15 7c 4a 7f b9 79 37 9e 48 01 c8 48 8b 4d f0 48 89 01 48 89 45 f8 48 8b 45 f8 48 c1 e8 1e 48 8b 4d f8 48 31 c1 48 b8 b9 e5 e4 1c 6d 47 58 bf 48 0f af c8 48 89 4d f8 48 8b 45 f8 48 c1 e8 1b 48 8b 4d f8 48 31 c1}  //weight: 1, accuracy: High
        $x_2_2 = {8b 45 f4 48 63 c0 48 c1 e0 01 48 8b 4d f8 48 01 c1 8b 45 f4 48 63 c0 48 8b 55 10 48 01 c2 0f b6 12 0f b6 45 20 31 c2 0f b7 d2 66 89 11}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

