rule Trojan_Win32_Quasarrat_2147982570_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Quasarrat!atmn"
        threat_id = "2147982570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Quasarrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "34"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "schtasks" wide //weight: 5
        $x_5_2 = "/rl HIGHEST /f" wide //weight: 5
        $x_7_3 = "Microsoft Edge" wide //weight: 7
        $x_10_4 = "\\AppData\\Roaming\\SubDir\\Edge.exe" wide //weight: 10
        $x_7_5 = "/sc ONLOGON" wide //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Quasarrat_2147982570_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Quasarrat!atmn"
        threat_id = "2147982570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Quasarrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/sc ONLOGON" wide //weight: 10
        $x_10_4 = "/rl HIGHEST" wide //weight: 10
        $x_2_5 = {2f 00 74 00 6e 00 20 00 [0-1] 73 00 76 00 68 00 6f 00 73 00 74 00 33 00 32 00}  //weight: 2, accuracy: Low
        $x_2_6 = {2f 00 74 00 6e 00 20 00 [0-1] 77 00 69 00 6e 00 6c 00 6f 00 67 00 73 00 6f 00 6e 00}  //weight: 2, accuracy: Low
        $x_3_7 = {2f 00 74 00 72 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 53 00 75 00 62 00 44 00 69 00 72 00 5c 00 43 00 6c 00 69 00 65 00 6e 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_8 = {2f 00 74 00 72 00 20 00 [0-1] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 77 00 69 00 6e 00 6c 00 6f 00 67 00 73 00 6f 00 6e 00 5c 00 77 00 69 00 6e 00 6c 00 6f 00 67 00 73 00 6f 00 6e 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Quasarrat_2147982570_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Quasarrat!atmn"
        threat_id = "2147982570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Quasarrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_3 = "QQB0AEwAbwBnAG8AbgAg" wide //weight: 10
        $x_10_4 = "AEEAbABsAG8AdwBTAHQAYQByAHQASQBmAE8AbgBCAGEAdAB0AGUAcgBpAGUAcwAg" wide //weight: 10
        $x_10_5 = "eQBcAEEAcABwAEQAYQB0AGEAXABSAG8AYQBtAGkAbgBnAFwA" wide //weight: 10
        $x_10_6 = "RQB4AGUAYwB1AHQAZQAg" wide //weight: 10
        $x_10_7 = "agAuAGIAYQB0ACIA " wide //weight: 10
        $x_10_8 = "YwBtAGQALgBlAHgAZQAn" wide //weight: 10
        $x_10_9 = "AFIAZQBnAGkAcwB0AGUAcgAtAFMAYwBoAGUAZAB1AGwAZQBkAFQAYQBzAGsA" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Quasarrat_2147982570_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Quasarrat!atmn"
        threat_id = "2147982570"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Quasarrat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "GetKeyloggerLogsDirectoryResponse" ascii //weight: 3
        $x_2_2 = "GetPasswordsResponse" ascii //weight: 2
        $x_2_3 = "DoShellExecuteResponse" ascii //weight: 2
        $x_1_4 = "DoStartupItemAdd" ascii //weight: 1
        $x_2_5 = ">> Failed to creation shell session: " wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

