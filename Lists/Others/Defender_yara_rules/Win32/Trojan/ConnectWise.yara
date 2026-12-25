rule Trojan_Win32_ConnectWise_2147982569_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ScreenConnect.ClientService.exe" wide //weight: 10
        $x_10_2 = "?e=Access" wide //weight: 10
        $x_10_3 = "y=Guest" wide //weight: 10
        $x_10_4 = "h=syguihdburb.com" wide //weight: 10
        $x_10_5 = "p=8041" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ConnectWise_2147982569_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ScreenConnect.ClientService.exe" wide //weight: 10
        $x_10_2 = "?e=Access" wide //weight: 10
        $x_10_3 = "y=Guest" wide //weight: 10
        $x_10_4 = "h=win-livfrvqfmko" wide //weight: 10
        $x_10_5 = "p=8041" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ConnectWise_2147982569_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "msiexec.exe" wide //weight: 10
        $x_10_2 = {5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 53 00 74 00 75 00 62 00 4c 00 61 00 75 00 6e 00 63 00 68 00 65 00 72 00 5f 00 90 00 02 00 25 00 5c 00 42 00 61 00 63 00 6b 00 67 00 72 00 6f 00 75 00 6e 00 64 00 41 00 70 00 70 00 2e 00 6d 00 73 00 69 00}  //weight: 10, accuracy: High
        $x_10_3 = "/norestart" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ConnectWise_2147982569_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ScreenConnect.ClientService.exe" wide //weight: 10
        $x_10_2 = "?e=Access" wide //weight: 10
        $x_10_3 = "y=Guest" wide //weight: 10
        $x_10_4 = "h=midnightdynastyforge.com" wide //weight: 10
        $x_10_5 = "p=8041" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ConnectWise_2147982569_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "42"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ScreenConnect.ClientService.exe" wide //weight: 10
        $x_10_2 = "?e=Access" wide //weight: 10
        $x_10_3 = "y=Guest" wide //weight: 10
        $x_2_4 = "h=relay.stayantplod.org" wide //weight: 2
        $x_2_5 = "h=dolphlinksan.online" wide //weight: 2
        $x_10_6 = "p=8041" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_ConnectWise_2147982569_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "34"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "schtasks" wide //weight: 5
        $x_7_2 = "/tn MicrosoftEdgeUpdate" wide //weight: 7
        $x_10_3 = "\\AppData\\Local\\MicrosoftEdgeUpdate\\MicrosoftEdgeUpdate.exe" wide //weight: 10
        $x_7_4 = "/sc ONLOGON" wide //weight: 7
        $x_5_5 = "/rl LIMITED" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ConnectWise_2147982569_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ConnectWise!atmn"
        threat_id = "2147982569"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ConnectWise"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Security update for Adobe Flash Player" wide //weight: 3
        $x_3_2 = "C:\\Program Files\\ScreenConnect Client\\SystemCheck.msi" wide //weight: 3
        $x_3_3 = "start \"ScreenConnect ClientService\"" wide //weight: 3
        $x_1_4 = "\" /qn /norestart INSTALLDIR=\"" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

