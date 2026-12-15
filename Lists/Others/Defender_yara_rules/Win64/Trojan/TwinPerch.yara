rule Trojan_Win64_TwinPerch_A_2147984268_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/TwinPerch.A!dha"
        threat_id = "2147984268"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "TwinPerch"
        severity = "Critical"
        info = "dha: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "https://github.com/PowerShell/Win32-OpenSSH/releases/download/" wide //weight: 1
        $x_1_2 = "msiexec /i \"C:\\ProgramData\\ssh.msi\" /quiet /qn" wide //weight: 1
        $x_1_3 = "C:\\ProgramData\\ssh\\administrators_authorized_keys" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

