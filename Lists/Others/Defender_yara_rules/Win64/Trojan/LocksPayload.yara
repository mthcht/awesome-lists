rule Trojan_Win64_LocksPayload_A_2147985284_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/LocksPayload.A"
        threat_id = "2147985284"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "LocksPayload"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {42 8a 5c 15 ?? 41 00 db 45 02 1c 00 41 0f b6 f3 40 8a 7c 35 ?? 42 88 7c 15 ?? 88 5c 35 ?? 48 ff c0 4c 39 c8 be 00 00 00 00 48 0f 44 c6 49 ff c2 49 81 fa 00 01 00 00 75 c7}  //weight: 6, accuracy: Low
        $x_6_2 = {41 0f b7 5c 79 08 41 89 de 41 c1 ee 0c 41 83 fe 0a 74 06 41 83 fe 03 75 10 81 e3 ff 0f 00 00 45 8b 31 4d 01 ee 4a 01 14 33 48 ff c7 48 39 fe 75 cf}  //weight: 6, accuracy: High
        $x_6_3 = {66 c7 06 48 b8 48 8d 05 ?? ?? ?? ?? 48 89 46 02 66 c7 46 0a ff e0 44 8b 45 ?? 49 89 e9 ba 0c 00 00 00 48 89 f1 ff 15 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 41 b8 0c 00 00 00 48 89 c1 48 89 f2 ff 15}  //weight: 6, accuracy: Low
        $x_3_4 = "NOXSTG2" ascii //weight: 3
        $x_3_5 = "nox.syscall.stub.v1" ascii //weight: 3
        $x_3_6 = "AmsiScanBuffer" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 3 of ($x_3_*))) or
            ((2 of ($x_6_*) and 1 of ($x_3_*))) or
            ((3 of ($x_6_*))) or
            (all of ($x*))
        )
}

