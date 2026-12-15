rule Trojan_Win32_NmsStage_A_2147984236_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NmsStage.A"
        threat_id = "2147984236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NmsStage"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {02 8e b7 16 31 ?? ?? 72 ?? ?? ?? ?? 02 6f ?? ?? ?? ?? 03 2c ?? 03 8e b7 16 31 ?? ?? 72 ?? ?? ?? ?? 03 6f ?? ?? ?? ?? ?? 72 ?? ?? ?? ?? ?? 14 6f ?? ?? ?? ?? 26}  //weight: 8, accuracy: Low
        $x_2_2 = "MSFT_MpPreference" wide //weight: 2
        $x_2_3 = "DisableRealtimeMonitoring" wide //weight: 2
        $x_4_4 = "wmi exclusion not applied -> try disable RT" wide //weight: 4
        $x_4_5 = "payload itself flagged by Defender: need exclusion (tamper off) or a repacked variant" wide //weight: 4
        $x_3_6 = "http://193.239.166.54:81/report.php" wide //weight: 3
        $x_3_7 = "ftp://194.36.178.241/upsupx3.exe" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_8_*) and 2 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 2 of ($x_3_*))) or
            ((1 of ($x_8_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

