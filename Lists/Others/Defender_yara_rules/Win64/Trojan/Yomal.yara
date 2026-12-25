rule Trojan_Win64_Yomal_2147985342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Yomal!atmn"
        threat_id = "2147985342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Yomal"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "schtasks.exe /create /tn \"wizardTask\" /tr \"\\\"%s\\\"\" /sc onlogon /rl highest /f" wide //weight: 3
        $x_3_2 = "AsistenService" wide //weight: 3
        $x_3_3 = "CommandLineEventConsumer" wide //weight: 3
        $x_3_4 = "KEY 0x%02X" ascii //weight: 3
        $x_3_5 = "WriteProcessMemory" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

