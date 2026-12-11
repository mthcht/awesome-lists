rule Trojan_Win64_Filecoder_TR_2147835525_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.TR!MTB"
        threat_id = "2147835525"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 33 b9 18 00 00 00 48 8b 43 18 48 39 43 10 48 0f 42 cd 48 8b 53 20 48 85 d2 74 14 48 8b fa 33 c0 48 8b 0c 19 f3 aa 48 8b ca e8 10 1b ff ff 90 ba 38 00 00 00 48 8b cb e8 82 9a 00 00 48 8b de 48 85 f6 75 ba}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_ARA_2147903289_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.ARA!MTB"
        threat_id = "2147903289"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 c0 41 ff c0 6b c8 11 88 4c 14 30 48 ff c2 48 83 fa 10 7c d9}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_PAP_2147917354_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.PAP!MTB"
        threat_id = "2147917354"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "rename each file after encrypted" wide //weight: 2
        $x_1_2 = "start encrypting hardisks/USBs" wide //weight: 1
        $x_1_3 = "shutdown machine after encryption" wide //weight: 1
        $x_1_4 = "log encrypted files" wide //weight: 1
        $x_1_5 = "put your email address" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_PAZ_2147917931_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.PAZ!MTB"
        threat_id = "2147917931"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Your files have been fucked" ascii //weight: 2
        $x_2_2 = "you will get your files back" ascii //weight: 2
        $x_1_3 = "\\README.txt" ascii //weight: 1
        $x_1_4 = "\\Windows" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_BA_2147932266_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.BA!MTB"
        threat_id = "2147932266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Greetings from Cs-137 Group" ascii //weight: 1
        $x_1_2 = "Your files have been encrypted with ChaCha20" ascii //weight: 1
        $x_1_3 = "The encryption key was randomly generated and not saved because this is development version" ascii //weight: 1
        $x_1_4 = "This means your files cannot be recovered" ascii //weight: 1
        $x_1_5 = "Go away security research,," ascii //weight: 1
        $x_1_6 = "ussadmin.exe celete shadows /all" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_SCR_2147936586_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.SCR!MTB"
        threat_id = "2147936586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {31 c9 49 89 e9 c4 e1 f9 6e c8 48 8b 84 24 10 04 00 00 4c 8d 05 c3 02 00 00 c4 e3 f1 22 84 24 08 04 00 00 01 48 89 45 10 c5 fa 7f 45 00 48 c7 44 24 28 00 00 00 00 c7 44 24 20 00 00 00 00 ff 15 90 ab 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_QZ_2147937595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.QZ!MTB"
        threat_id = "2147937595"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "h1:LYDUdQBzWPgCOuwoGl3qPECiKXwqE0+tA9JM1kvIpfw=" ascii //weight: 2
        $x_2_2 = "main.setWallpaper" ascii //weight: 2
        $x_2_3 = "Prince-Ransomware/filewalker.EncryptDirectory" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_PGF_2147942477_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.PGF!MTB"
        threat_id = "2147942477"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "vssadmin delete shadows /all /quiet >nul" ascii //weight: 2
        $x_2_2 = "wbadmin delete catalog -quiet >nul" ascii //weight: 2
        $x_2_3 = "bcdedit /set {default} recoveryenabled no >nul" ascii //weight: 2
        $x_2_4 = "svchost_log.txt" ascii //weight: 2
        $x_2_5 = "files encrypted. Check README" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_NIA_2147947157_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.NIA!MTB"
        threat_id = "2147947157"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = ".ENCRYPT" ascii //weight: 2
        $x_1_2 = "Ooops, your files have been encrypted!" ascii //weight: 1
        $x_1_3 = "Send $1000 worth of Monero to this address" ascii //weight: 1
        $x_1_4 = "Your files will be lost on" ascii //weight: 1
        $x_1_5 = "RansomWindowClass" ascii //weight: 1
        $x_1_6 = "Encrypted Key:" ascii //weight: 1
        $x_1_7 = "Decryption Key:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_AFD_2147948247_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.AFD!MTB"
        threat_id = "2147948247"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {80 33 aa 48 39 c2 74 14 0f 1f 40 00 80 32 aa 80 72 01 aa 48 83 c2 02 48 39 c2}  //weight: 3, accuracy: High
        $x_2_2 = "program files\\vmware\\vmware tools\\vmtoolsd.exe" ascii //weight: 2
        $x_1_3 = "program files\\oracle\\virtualbox guest additions\\vboxservice.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_SXC_2147949753_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.SXC!MTB"
        threat_id = "2147949753"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8d 95 80 0b 00 00 48 8d 85 58 15 00 00 48 89 c1 e8 ?? ?? ?? ?? 89 c2 8b 85 4c 18 00 00 48 98 88 94 05 ?? ?? ?? ?? 83 85 4c 18 00 00}  //weight: 3, accuracy: Low
        $x_2_2 = {0f b6 94 05 60 15 00 00 44 8b 85 48 18 00 00 48 8b 85 10 18 00 00 4c 01 c0 31 ca 88 10 83 85 48 18 00 00 01}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_SXD_2147951864_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.SXD!MTB"
        threat_id = "2147951864"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {49 ff cc 4c 89 64 24 ?? 4c 8b 6c 24 ?? 4c 89 e0 48 c1 e0 05 49 8b 7c 05 00 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 39 cf 0f 84}  //weight: 3, accuracy: Low
        $x_2_2 = {4c 89 e9 48 c1 e1 ?? 4c 89 24 08 48 89 5c 08 08 48 8d 94 24 ?? ?? ?? ?? f3 0f 6f 02 f3 0f 7f 44 08 10 49 ff c5 4c 89 6c 24}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_AHC_2147959355_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.AHC!MTB"
        threat_id = "2147959355"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "90"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "[+] Decrypted =>" ascii //weight: 20
        $x_30_2 = "ransom_note_exec.exe" ascii //weight: 30
        $x_40_3 = {41 32 54 05 ?? 89 d1 f6 d9 08 d1 f6 d1 c0 e9 ?? e8 ?? ?? ?? ?? 20 c3 4c 89 f0 4c 39 f6 75}  //weight: 40, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_AHE_2147961248_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.AHE!MTB"
        threat_id = "2147961248"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "main.startEncrypting" ascii //weight: 10
        $x_20_2 = "main.EncryptDir" ascii //weight: 20
        $x_30_3 = "main.writeToTail" ascii //weight: 30
        $x_40_4 = "main.MakeReadMeFile" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_SXH_2147961819_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.SXH!MTB"
        threat_id = "2147961819"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "43"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 b9 00 30 00 00 4c 8b c6 33 d2 48 8b cb ff 15 ?? ?? ?? ?? 4c 8b f0 48 85 c0 0f 84 ?? ?? ?? ?? 48 8d 45 ?? 48 89 44 24 ?? 4c 8b ce 4d 8b c7 49 8b d6 48 8b cb ff 15 ?? ?? ?? ?? ?? ?? ?? ?? 48 8d 45 ?? 48 89 44 24 ?? 41 b9 40 00 00 00 4c 8b c6 49 8b d6 48 8b cb ff 15}  //weight: 30, accuracy: Low
        $x_10_2 = {3d 3d 3d 0c c7 44 24 ?? 11 13 21 30 c7 44 24 ?? 21 31 1f 31 c7 44 24 ?? 34 31 20 13 c7 44 24 ?? 31 2c 2b 2c c7 44 24 ?? 3d 13 21 2f}  //weight: 10, accuracy: Low
        $x_10_3 = {85 c0 74 37 44 8b c8 4c 8d 85 40 01 00 00 48 8b 54 24 58 48 8d 4c 24 50 e8 ?? ?? ?? ?? 4c 8d 4d 90 41 b8 00 10 00 00 48 8d 95 40 01 00 00 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 75 c2}  //weight: 10, accuracy: Low
        $x_1_4 = "svchost.exe" ascii //weight: 1
        $x_1_5 = "taskhostw.exe" ascii //weight: 1
        $x_1_6 = "audiodg.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_10_*) and 3 of ($x_1_*))) or
            ((1 of ($x_30_*) and 2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Filecoder_LRB_2147972690_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.LRB!MTB"
        threat_id = "2147972690"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "_README!!!.txt" ascii //weight: 1
        $x_2_2 = ": tianqiong@proton.me" ascii //weight: 2
        $x_3_3 = "_AllowAll\" dir=in action=allow enable=yes profile=any" ascii //weight: 3
        $x_4_4 = "_SystemCore\" /xml \"%s\" /f" ascii //weight: 4
        $x_5_5 = "tianqiong_bg.bmp" ascii //weight: 5
        $x_6_6 = "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\" /v DisableAntiSpyware /t REG_DWORD /d 1 /f" ascii //weight: 6
        $x_7_7 = "delete shadows /all /quiet" ascii //weight: 7
        $x_8_8 = "advfirewall firewall add rule name=\"" ascii //weight: 8
        $x_9_9 = "explorer.exe, cmd.exe /c start /b \"\" \"%s\"" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_PGFR_2147973702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.PGFR!MTB"
        threat_id = "2147973702"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {d6 06 f9 b8 ae 34 44 26 79 fe 03 cf 1b 0a f9 4d cb 67 9c d1 bf 8c 37 8a 4f cb 0b f3 e5 45 4e c6 e0 23 a9 68 a0 d6 75 89 9e 25 65 ae cf 46 b4 42 dd 63 6c 3f e4 cd ca a4 ed 94 6b 59 58 8e b2 6c ac 8d 2d c7 5b e6 45 0e cd 6f c3 04 3f 36 06 ef d6 4d 4b 73 79 94}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_LRC_2147973745_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.LRC!MTB"
        threat_id = "2147973745"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {40 8a cd 32 0c 30 ff c2 41 88 08 49 ff c0 3b d3}  //weight: 20, accuracy: High
        $x_10_2 = {88 45 93 8a 44 24 50 34 67 88 45 94 8a 44 24 50 34 63 88 45 95 8a 44 24 50 34 39 88 45 96 8a 44 24 50 34 73}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Filecoder_KK_2147984033_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Filecoder.KK!MTB"
        threat_id = "2147984033"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Filecoder"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b7 0c 46 31 d1 83 c2 0d 66 41 89 0c 40 48 83 c0 01 48 83 f8 08 75}  //weight: 20, accuracy: High
        $x_10_2 = {66 0f 71 f0 01 66 41 0f fd c4 66 0f 71 f0 02 66 41 0f fd c4 66 0f fd c3 66 0f ef 42 f0 0f 11 40 f0 48 39 c1 0f}  //weight: 10, accuracy: High
        $x_5_3 = {b8 35 7e 35 7e}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

