rule Backdoor_Win64_FontDrvHost_A_2147984241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/FontDrvHost.A"
        threat_id = "2147984241"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "FontDrvHost"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 94 24 ?? ?? ?? ?? 8b 84 24 ?? ?? ?? ?? 80 fa 11 0f 87 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? 48 63 14 91 48 01 ca ff e2}  //weight: 20, accuracy: Low
        $x_20_2 = {4c 89 f2 49 89 d8 f3 0f 6f 00 0f 11 45 ?? f3 0f 6f 40 10 0f 11 45 ?? 48 8b 40 20 48 89 45 ?? e8 ?? ?? ?? ?? 49 8d 0c 1e 4d 89 e8 48 89 ea 4c 8b 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 89 e9 89 c3 e8 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? 85 db}  //weight: 20, accuracy: Low
        $x_20_3 = {48 c7 c1 01 00 00 80 48 c7 44 24 ?? 00 00 00 00 48 8d 15 ?? ?? ?? ?? 83 f8 01 48 8d 44 24 ?? 48 c7 44 24 30 00 00 00 00 48 83 d1 00 48 89 44 24 38 45 31 c9 45 31 c0 c7 44 24 28 02 00 00 00 c7 44 24 20 00 00 00 00 ff 15 ?? ?? ?? ?? 85 c0}  //weight: 20, accuracy: Low
        $x_10_4 = "net: REGISTER_ACK signature INVALID" ascii //weight: 10
        $x_10_5 = "task %s opcode=%u args=%s" ascii //weight: 10
        $x_10_6 = "net: connect chan=%llu -> %s:%u" ascii //weight: 10
        $x_10_7 = "chain: callback updated -> %s:%u%s" ascii //weight: 10
        $x_10_8 = "/SC ONLOGON /RL HIGHEST /F >NUL 2>&1" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 4 of ($x_10_*))) or
            ((2 of ($x_20_*) and 2 of ($x_10_*))) or
            ((3 of ($x_20_*))) or
            (all of ($x*))
        )
}

