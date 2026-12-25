rule Ransom_Win64_Mallox_CCCM_2147892846_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.CCCM!MTB"
        threat_id = "2147892846"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "HOW TO BACK FILES.txt" wide //weight: 1
        $x_1_2 = "-path" wide //weight: 1
        $x_1_3 = "-queue" wide //weight: 1
        $x_1_4 = "C:\\HOW TO RECOVER !!.TXT" wide //weight: 1
        $x_1_5 = "SeDebugPrivilege" wide //weight: 1
        $x_1_6 = "Do NOT shutdown OR reboot your PC: this might damage your files permanently !" wide //weight: 1
        $x_1_7 = "shutdownwithoutlogon" wide //weight: 1
        $x_1_8 = "delete shadows /all /quiet" wide //weight: 1
        $x_1_9 = "SOFTWARE\\Raccine" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_AMAA_2147909699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.AMAA!MTB"
        threat_id = "2147909699"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Your data has been stolen and encrypted" ascii //weight: 1
        $x_1_2 = "We will delete the stolen data and help with the recovery of encrypted files after payment has been made" ascii //weight: 1
        $x_1_3 = "wtyafjyhwqrgo4a45wdvvwhen3cx4euie73qvlhkhvlrexljoyuklaad.onion" ascii //weight: 1
        $x_1_4 = "HOW TO BACK FILES.txt" ascii //weight: 1
        $x_1_5 = "delete shadows /all /quiet" ascii //weight: 1
        $x_1_6 = "SOFTWARE\\Microsoft\\PolicyManager\\default\\Start\\HideRestart" ascii //weight: 1
        $x_1_7 = ".mallox" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_MKB_2147909723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.MKB!MTB"
        threat_id = "2147909723"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 98 41 8b 4c 83 fc 8b c1 c1 e8 1e 33 c1 69 c0 65 89 07 6c 03 d0 49 63 c0 41 89 14 83}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_AMA_2147915511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.AMA!MTB"
        threat_id = "2147915511"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Your data has been stolen and encrypted" ascii //weight: 1
        $x_1_2 = "We will delete the stolen data and help with the recovery of encrypted files after payment has been made" ascii //weight: 1
        $x_1_3 = "Do not try to change or restore files yourself, this will break them" ascii //weight: 1
        $x_1_4 = "We provide free decryption for any 3 files up to 3MB in size on our website" ascii //weight: 1
        $x_1_5 = "Run TOR browser and open the site: wtyafjyhwqrgo4a45wdvvwhen3cx4euie73qvlhkhvlrexljoyuklaad.onion/mallox/privateSignin" ascii //weight: 1
        $x_1_6 = "targetinfo.txt" wide //weight: 1
        $x_1_7 = "delete shadows /all /quiet" wide //weight: 1
        $x_1_8 = "SOFTWARE\\Raccine" wide //weight: 1
        $x_1_9 = "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\Raccine" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_C_2147946172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.C!MTB"
        threat_id = "2147946172"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Your files has been encrypted" ascii //weight: 3
        $x_3_2 = "delete shadows /all /quiet" wide //weight: 3
        $x_1_3 = "$windows.~ws" wide //weight: 1
        $x_1_4 = "$windows.~bt" wide //weight: 1
        $x_1_5 = "FILE RECOVERY.txt" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Ransom_Win64_Mallox_SX_2147960176_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.SX!MTB"
        threat_id = "2147960176"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f 57 c0 0f 11 01 4c 89 79 10 4c 89 79 18 0f 10 04 11 48 8d 49 20 48 8d 04 11 0f 11 41 e0 0f 10 4c 11 f0 0f 11 49 f0 4c 89 7c 11 f0 48 c7 44 11 f8 07 00 00 00 66 44 89 7c 11 e0 48 3b c3 75 c0}  //weight: 20, accuracy: High
        $x_20_2 = {c5 f9 ef c0 c5 f8 11 01 4c 89 79 10 4c 89 79 18 c5 fc 10 04 11 c5 fc 11 01 4c 89 7c 11 10 48 c7 44 11 18 07 00 00 00 66 44 89 3c 11 48 8d 49 20 48 8d 04 11 48 3b c3 75 c7}  //weight: 20, accuracy: High
        $x_5_3 = "Your files has been encrypted" ascii //weight: 5
        $x_5_4 = "Include your key in your letter" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 2 of ($x_5_*))) or
            ((2 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Ransom_Win64_Mallox_MX_2147964437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.MX!MTB"
        threat_id = "2147964437"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Your files has been encrypted" ascii //weight: 1
        $x_1_2 = "free decyrption" ascii //weight: 1
        $x_1_3 = "To recover" ascii //weight: 1
        $x_1_4 = "$windows.~bt" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_AXD_2147969733_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.AXD!MTB"
        threat_id = "2147969733"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "delete shadows /all /quiet" wide //weight: 5
        $x_2_2 = "\\sysnative\\vssadmin.exe" wide //weight: 2
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\vssadmin.exe" wide //weight: 1
        $x_1_4 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\wmic.exe" wide //weight: 1
        $x_1_5 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\wbadmin.exe" wide //weight: 1
        $x_1_6 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\bcdedit.exe" wide //weight: 1
        $x_1_7 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\powershell.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_AMTB_2147984471_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox!AMTB"
        threat_id = "2147984471"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "rox.txt" ascii //weight: 1
        $x_1_2 = "http://193.143.1.163/" ascii //weight: 1
        $x_1_3 = "Error init target key" ascii //weight: 1
        $x_1_4 = ".lock" ascii //weight: 1
        $x_1_5 = "Error init session key" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_DA_2147984532_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox.DA!MTB"
        threat_id = "2147984532"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "l_no_alloc@V<lambda_c47a8ea8eb0de5acdc0be58edaef8318>@@_NAEAV?$UniqueHandle@PEAXH$1?CloseHandle@@YAHPEAX@Z@detail@handle@meta@@@s" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_Win64_Mallox_2147985312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Mallox!atmn"
        threat_id = "2147985312"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Mallox"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "RECOVERY INFORMATION.txt" wide //weight: 1
        $x_5_2 = "block device header file is exists, please rename and backup it and re-run again." wide //weight: 5
        $x_3_3 = "Error init target key" wide //weight: 3
        $x_4_4 = "Error on change pos, total performed: " wide //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

