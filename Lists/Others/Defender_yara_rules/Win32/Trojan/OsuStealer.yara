rule Trojan_Win32_OsuStealer_2147985320_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/OsuStealer!atmn"
        threat_id = "2147985320"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "OsuStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "AntiVPN.exe" ascii //weight: 2
        $x_2_2 = "SecurityHealthHost.exe" wide //weight: 2
        $x_1_3 = "RegisterRawInputDevices" ascii //weight: 1
        $x_1_4 = "ToUnicode" ascii //weight: 1
        $x_1_5 = "BitBlt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

