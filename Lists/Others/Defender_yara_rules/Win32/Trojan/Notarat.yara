rule Trojan_Win32_Notarat_2147984550_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Notarat!atmn"
        threat_id = "2147984550"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Notarat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "{\"username\":\"notarat\"" ascii //weight: 3
        $x_3_2 = "`\\n**Token:** ```" ascii //weight: 3
        $x_2_3 = "https://notarat.anouarbekhouche5.workers.dev/downloads/notarat.exe" wide //weight: 2
        $x_2_4 = "schtasks.exe /create /tn MicrosoftEdgeUpdateTaskMachineUA /tr \"\\\"" wide //weight: 2
        $x_1_5 = "Local\\notarat_" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

