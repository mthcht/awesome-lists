rule Trojan_Win32_Gamehack_2147983768_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Gamehack!atmn"
        threat_id = "2147983768"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Gamehack"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "bcdedit /set hypervisorlaunchtype off" wide //weight: 2
        $x_1_2 = "The driver mapper cannot load while these are enabled." wide //weight: 1
        $x_2_3 = "kd2.exe" ascii //weight: 2
        $x_1_4 = "kernel-mode.sys" wide //weight: 1
        $x_2_5 = "Mapping kernel driver..." ascii //weight: 2
        $x_1_6 = "Driver mapped" ascii //weight: 1
        $x_2_7 = "Traces scrubbed" ascii //weight: 2
        $x_3_8 = "aimbot branch hit" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

