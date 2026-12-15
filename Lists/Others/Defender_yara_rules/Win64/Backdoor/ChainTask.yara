rule Backdoor_Win64_ChainTask_A_2147984238_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/ChainTask.A"
        threat_id = "2147984238"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "ChainTask"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_18_1 = {48 63 cb 48 89 7c 24 ?? 49 89 f1 48 69 c9 82 01 00 00 49 89 c0 48 8d 54 24 ?? 48 01 e9 e8 ?? ?? ?? ?? 85 c0}  //weight: 18, accuracy: Low
        $x_12_2 = "net: C->A TUN_DATA chan=%llu ack=%u seq=%u len=%u" ascii //weight: 12
        $x_10_3 = "schtasks /%s /TN \"Microsoft\\Windows\\%s\" /TR \"\\\"%s\\\"\" /SC ONLOGON /RL HIGHEST /F >NUL 2>&1" ascii //weight: 10
        $x_8_4 = "task %s opcode=%u args=%s" ascii //weight: 8
        $x_8_5 = "net: REGISTER_ACK signature INVALID" ascii //weight: 8
        $x_8_6 = "upgrade: size/hash mismatch (.part kept)" ascii //weight: 8
        $x_8_7 = "chain: plaintext value refused (rpc not trusted)" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_8_*))) or
            ((1 of ($x_10_*) and 2 of ($x_8_*))) or
            ((1 of ($x_12_*) and 1 of ($x_8_*))) or
            ((1 of ($x_12_*) and 1 of ($x_10_*))) or
            ((1 of ($x_18_*) and 1 of ($x_8_*))) or
            ((1 of ($x_18_*) and 1 of ($x_10_*))) or
            ((1 of ($x_18_*) and 1 of ($x_12_*))) or
            (all of ($x*))
        )
}

