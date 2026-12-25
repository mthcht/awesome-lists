rule Worm_Win32_IISNemesLoader_A_2147985285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemesLoader.A"
        threat_id = "2147985285"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemesLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 01 00 00 00 48 6b c0 03 48 8b 4c 24 ?? c6 04 01 07 b8 01 00 00 00 48 6b c0 04 48 8b 4c 24 ?? c6 04 01 80 b8 01 00 00 00 48 6b c0 05 48 8b 4c 24 ?? c6 04 01 c3}  //weight: 5, accuracy: Low
        $x_5_2 = "cliudbet.com" ascii //weight: 5
        $x_3_3 = "MicrosoftEdgeUpdate_mutex" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

