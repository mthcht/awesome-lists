rule Trojan_Win64_JiancaiLoader_A_2147984377_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/JiancaiLoader.A"
        threat_id = "2147984377"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "JiancaiLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b8 01 00 00 00 48 6b c0 00 48 8b 4c 24 ?? c6 04 01 b8 b8 01 00 00 00 48 6b c0 01 48 8b 4c 24 ?? c6 04 01 57 b8 01 00 00 00 48 6b c0 02 48 8b 4c 24 ?? c6 04 01 00 b8 01 00 00 00 48 6b c0 03 48 8b 4c 24 ?? c6 04 01 07}  //weight: 10, accuracy: Low
        $x_10_2 = {48 83 7c 24 ?? 00 74 ?? c7 44 24 ?? 00 00 00 00 4c 8d 4c 24 ?? 41 b8 40 00 00 00 ba 01 00 00 00 48 8b 4c 24 ?? ff 15 ?? ?? ?? ?? 85 c0 74 ?? b8 01 00 00 00 48 6b c0 00 48 8b 4c 24 ?? c6 04 01 c3 4c 8d 4c 24 ?? 44 8b 44 24 ?? ba 01 00 00 00 48 8b 4c 24 ?? ff 15 ?? ?? ?? ?? 90}  //weight: 10, accuracy: Low
        $x_4_3 = "ftp.jiancai008.com" ascii //weight: 4
        $x_4_4 = "MicrosoftEdgeUpdate_mutex" ascii //weight: 4
        $x_4_5 = "iisadmin.exe" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

