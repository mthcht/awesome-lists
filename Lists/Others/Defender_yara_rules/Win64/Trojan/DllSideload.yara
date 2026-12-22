rule Trojan_Win64_DllSideload_2147985003_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllSideload!atmn"
        threat_id = "2147985003"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllSideload"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "credui-unstripped.dll" ascii //weight: 3
        $x_3_2 = "ScreenConnect.ClientSetup.msi" ascii //weight: 3
        $x_3_3 = "msiexec.exe /i \"%s\" /qn /norestart" ascii //weight: 3
        $x_3_4 = "cmd.exe /C choice /T 2 /D Y > nul & del /F /Q \"%s\" & del /F /Q \"%s\"" ascii //weight: 3
        $x_1_5 = "https://thetromalwinner.top/Bin/ScreenConnect.ClientSetup.msi?e=Access&y=Guest" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

