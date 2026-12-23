rule Trojan_Win32_Chaos_2147985064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Chaos!atmn"
        threat_id = "2147985064"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Chaos"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SPECTRAL AI AGENT" wide //weight: 3
        $x_3_2 = "Disable all security (Windows Defender, firewall, any AV/EDR)" wide //weight: 3
        $x_3_3 = "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v Spectral /t REG_SZ" wide //weight: 3
        $x_3_4 = "schtasks /create /tn Spectral /tr" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

