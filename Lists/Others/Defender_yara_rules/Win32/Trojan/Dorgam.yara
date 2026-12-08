rule Trojan_Win32_Dorgam_AMTB_2147983720_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Dorgam!AMTB"
        threat_id = "2147983720"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Dorgam"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Server.exe" ascii //weight: 2
        $x_2_2 = "8M8i8c8r8o3s" ascii //weight: 2
        $x_2_3 = "fuckyou" ascii //weight: 2
        $n_100_4 = "Uninst.exe" ascii //weight: -100
        $n_100_5 = "Uninstaller.exe" ascii //weight: -100
        $n_100_6 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

