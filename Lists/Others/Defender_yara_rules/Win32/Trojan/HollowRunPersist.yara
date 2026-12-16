rule Trojan_Win32_HollowRunPersist_A_2147984376_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/HollowRunPersist.A"
        threat_id = "2147984376"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "HollowRunPersist"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_11_1 = {8d 45 e4 6a 10 6a 00 50 ff d6 6a 44 8d 45 a0 6a 00 50 ff d6 83 c4 18 8d 45 e4 33 f6 50 8d 45 a0 50 56 56 6a 04 56 56 56 56}  //weight: 11, accuracy: High
        $x_5_2 = {55 8b ec 51 53 56 57 33 f6 8d 45 fc 56 50 56 68 3f 00 0f 00 56 56 56}  //weight: 5, accuracy: High
        $x_8_3 = "Xtky|fwjaRnhwtxtkya\\nsit|x%SYaHzwwjsy[jwxntsa\\nsqtlts" ascii //weight: 8
        $x_3_4 = "C:\\Windows\\System32\\dllhost.exe" ascii //weight: 3
        $x_2_5 = "WriteProcessMemory" ascii //weight: 2
        $x_2_6 = "SetThreadContext" ascii //weight: 2
        $x_1_7 = "ResumeThread" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 1 of ($x_3_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_5_*) and 2 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_5_*))) or
            ((1 of ($x_11_*) and 1 of ($x_8_*))) or
            (all of ($x*))
        )
}

