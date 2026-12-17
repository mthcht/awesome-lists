rule Trojan_Win64_ZhzyWinlogon_A_2147984513_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZhzyWinlogon.A"
        threat_id = "2147984513"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZhzyWinlogon"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {44 89 7c 24 20 45 8b cf 45 8b c7 41 8b d7 48 8b cb ff 15 ?? ?? ?? ?? 4c 89 64 24 30 44 89 64 24 28 44 89 64 24 20 45 33 c9 45 33 c0 33 d2 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 74 ?? 33 d2 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 74 ?? 4c 8d 4d ?? 41 b8 00 10 00 00 48 8d 55 ?? 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 74 ?? 66 90 8b 45 ?? 85 c0 74}  //weight: 4, accuracy: Low
        $x_4_2 = {c7 44 24 20 98 3a 00 00 ba 98 3a 00 00 44 8b ca 44 8b c2 48 8b ce ff 15 ?? ?? ?? ?? 8b 47 10 48 83 7f 18 0f 76 03 48 8b 3f 48 8d 55 ?? 48 83 7d ?? 07 48 0f 47 55 ?? 4c 89 7c 24 30 89 44 24 28 89 44 24 20 4c 8b cf 41 b8 ff ff ff ff 48 8b ce ff 15 ?? ?? ?? ?? 85 c0}  //weight: 4, accuracy: Low
        $x_2_3 = "zhzy999.net" wide //weight: 2
        $x_1_4 = "Global\\winlogonMutex_9F3A2C1B" wide //weight: 1
        $x_1_5 = "schtasks /create /f /tn " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*) and 2 of ($x_1_*))) or
            ((2 of ($x_4_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

