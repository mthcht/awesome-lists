rule Backdoor_Win64_PrismAgent_A_2147984548_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/PrismAgent.A"
        threat_id = "2147984548"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "PrismAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b9 20 00 00 00 e8 ?? ?? ?? ?? 49 89 45 00 49 c7 45 10 15 00 00 00 49 c7 45 18 1f 00 00 00 0f 10 05 ?? ?? ?? ?? 0f 11 00 f2 0f 10 0d ?? ?? ?? ?? f2 0f 11 48 0d 40 88 78 15}  //weight: 10, accuracy: Low
        $x_4_2 = " completed (SHELL_EXEC pid=" ascii //weight: 4
        $x_4_3 = "uninstall requested; disconnecting and self-deleting" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

