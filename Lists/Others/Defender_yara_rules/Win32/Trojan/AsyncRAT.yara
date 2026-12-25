rule Trojan_Win32_AsyncRAT_BH_2147838608_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.BH!MTB"
        threat_id = "2147838608"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {f6 a4 c5 4e 52 b2 70 44 88 a8 80 05 1e 78 66 cc 80 74 83 d9 f9 cc 34 93 25 a2 04 74 b8 5a b5 46 33 8d a9 21 a8 be 02 ce a6 e0}  //weight: 1, accuracy: High
        $x_1_2 = {c0 b4 4c 8b dd 22 87 f8 f7 ae 3d 1f 12 e5 10 10 30 01 67 a1 e8 87 9f c4 17 3d 4e 81 bd 82 42 1e e1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_GFF_2147841702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.GFF!MTB"
        threat_id = "2147841702"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 84 3c ?? ?? ?? ?? 88 84 34 ?? ?? ?? ?? 88 8c 3c ?? ?? ?? ?? 0f b6 84 34 ?? ?? ?? ?? 8b 4c 24 14 03 c2 0f b6 c0 0f b6 84 04 ?? ?? ?? ?? 30 04 0b 43 3b 5c 24 10 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_A_2147842981_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.A!MTB"
        threat_id = "2147842981"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {c7 44 24 10 12 00 00 00 e8 ?? 93 fb ff 8b 44 24 14 8b 4c 24 18 8b 15 e8 ?? ?? 00 8b 1d ec ?? ?? 00 89 14 24 89 5c 24 04 89 44 24 08 89 4c 24 0c e8 ?? 4f ff ff 8b 44 24 14 8b 4c 24 10}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_A_2147842981_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.A!MTB"
        threat_id = "2147842981"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[p4] Load value written" ascii //weight: 1
        $x_1_2 = "[p5] persist done" ascii //weight: 1
        $x_1_3 = "[2] gate resolved" ascii //weight: 1
        $x_1_4 = "[3] url decoded" ascii //weight: 1
        $x_1_5 = "[4] alloc ok" ascii //weight: 1
        $x_1_6 = "[5] url opened" ascii //weight: 1
        $x_1_7 = "[6] download done" ascii //weight: 1
        $x_1_8 = "[7] size ok" ascii //weight: 1
        $x_1_9 = "[8] decrypted" ascii //weight: 1
        $x_1_10 = "[9] protect ok" ascii //weight: 1
        $x_1_11 = "[10] calling" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_EAP_2147844814_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.EAP!MTB"
        threat_id = "2147844814"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {97 a6 69 65 9c 72 06 3e 32 f7 46 29 b3 58 6c 61 81 23 d2 b9 2c 9b 32 81 27 d8 42 ae b2 83 2b d4 23 0b d2 23 b7 78 82 1c 68 81 fe e2}  //weight: 2, accuracy: High
        $x_2_2 = {86 43 38 90 65 3f 65 83 38 00 41 11 d4 40 11 fa 82 74 8a 6f 39 aa 4a 17 2a e0 17 2c 81 1a 5c e7 11 71 07 2b cb 63 92 26 e9 3a ee 31 78 3a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_B_2147849121_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.B!MTB"
        threat_id = "2147849121"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8a 04 11 32 05 ?? ?? ?? ?? 8b 4d ?? 8b 11 8b 4a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_C_2147851246_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.C!MTB"
        threat_id = "2147851246"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {2b d0 8a 82 ?? ?? ?? ?? 88 44 0c 30 41 81 f9}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_MBHL_2147852236_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.MBHL!MTB"
        threat_id = "2147852236"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {6f 00 72 00 5f 00 5f 00 31 00 2d ?? ?? ?? ?? 00 33 00 37 00 37}  //weight: 1, accuracy: Low
        $x_1_2 = {c4 43 40 00 bf f5 73 01 00 ff ff ff 08 00 00 00 01 00 00 00 19 00 05 00 e9 00 00 00 70 93 40 00 40 9b 40 00 88 28 40 00 78}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_MBHK_2147852450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.MBHK!MTB"
        threat_id = "2147852450"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 a0 c1 e0 06 8b 4d a0 8b 55 dc 89 04 8a 8b 45 a0 c1 e0 0c 8b 4d a0 8b 55 b4 89 04 8a 8b 45 a0 c1 e0 12}  //weight: 1, accuracy: High
        $x_1_2 = {60 18 40 00 10 f0 30 00 00 ff ff ff 08 00 00 00 01 00 00 00 01 00 00 00 e9 00 00 00 80 16 40 00 00 16 40 00 c4 14 40 00 78 00 00 00 7f 00 00 00 86 00 00 00 87}  //weight: 1, accuracy: High
        $x_1_3 = {42 42 f6 57 df 42 00 42 42 f6 57 df 42 00 00 42 42 f6 57 df 42 00 00 00 01 00 00 00 f4 1c 40 00 00 00 00 00 2c 27 40}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_DAX_2147888521_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.DAX!MTB"
        threat_id = "2147888521"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {31 00 00 84 3d af 15 5b e1 2e 49 80 2f 64 9d 1b 15 09 66 9a da 12 8d 35 02 3a 46 b1 18 e9 87 23 f0 39 75 3a 4f ad 33 99 66 cf 11 b7}  //weight: 1, accuracy: High
        $x_1_2 = {bb 4f 8e 27 d1 e5 28 8a 54 7e 21 3d fb fc fa a0 68 10 a7 38 08 00 2b 33 71 b5 43 6c 61 73 73}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_DV_2147895571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.DV!MTB"
        threat_id = "2147895571"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {6a 00 6a 00 68 ?? 67 42 00 ff 15 48 c1 41 00 8b d8 85 db 75 1b}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_D_2147898414_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.D!MTB"
        threat_id = "2147898414"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8d 34 39 f7 e9 03 d1 c1 fa ?? 8b c2 c1 e8 ?? 03 c2 0f be c0 6b c0 ?? 2a c8 80 c1 ?? 30 0e 8b 4d}  //weight: 2, accuracy: Low
        $x_1_2 = "ProcessorNameString" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_E_2147898770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.E!MTB"
        threat_id = "2147898770"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {80 2f 88 8b ?? ?? ?? ?? ?? 80 07 49 ?? ?? ?? ?? ?? ?? f6 2f 47 e2}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_EM_2147900272_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.EM!MTB"
        threat_id = "2147900272"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasks /Create /SC MINUTE /MO 15 /TN" ascii //weight: 1
        $x_1_2 = "MyLoader.bat" ascii //weight: 1
        $x_1_3 = "CollapseCheck_protectedv.exe" ascii //weight: 1
        $x_1_4 = "C:\\Path\\To\\YourApp.exe" ascii //weight: 1
        $x_1_5 = "Awdftg4grg5g5bf45hrgefeg4rgt4brh55rbdgdg" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_ASB_2147901201_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.ASB!MTB"
        threat_id = "2147901201"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "cw.rowlqig.cn" ascii //weight: 2
        $x_1_2 = "Users\\Public\\Downloads\\%s" ascii //weight: 1
        $x_1_3 = "SNwintvaanae" ascii //weight: 1
        $x_1_4 = "sandbox!!!" ascii //weight: 1
        $x_2_5 = {6a 00 68 80 00 00 00 6a 04 6a 00 6a 01 68 00 00 00 80 68 ?? ?? ?? 00 ff 15 ?? ?? ?? 00 89 45 f8 6a 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_G_2147901524_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.G!MTB"
        threat_id = "2147901524"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {ff 8b f0 ff 75}  //weight: 2, accuracy: High
        $x_2_2 = {ff 8a 1e 32 18 ff 75}  //weight: 2, accuracy: High
        $x_2_3 = {ff 88 18 8b 45 d0 83 c0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_F_2147901998_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.F!MTB"
        threat_id = "2147901998"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {6c ff 6c 70 ff fc 90 6c 68 ff 6c 74 ff fc 90 fb 11 6c 6c ff 6c 70 ff fc a0 6c 68 ff f5 01}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_ARAQ_2147908939_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.ARAQ!MTB"
        threat_id = "2147908939"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "7>\\+D7r4(qHc@3w95'Dd)gutJ$.resources" ascii //weight: 10
        $x_2_2 = "GetExecutingAssembly" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_DB_2147936521_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.DB!MTB"
        threat_id = "2147936521"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "54"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell" wide //weight: 1
        $x_1_2 = "Convert]::FromBase64String($" wide //weight: 1
        $x_1_3 = "DownloadData($" wide //weight: 1
        $x_50_4 = "[System.Reflection.Assembly]::Load($" wide //weight: 50
        $x_1_5 = "net.webclient" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_AMTB_2147947469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!AMTB"
        threat_id = "2147947469"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "mep   peSpeSep   peSpeSep   peSpeSep   peSpeSep   peSpeSep   peSpeSep   peSpeSep   peSpeSep   peSpeSep" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_AMTB_2147947469_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!AMTB"
        threat_id = "2147947469"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\winintSV\\winintSV\\obj\\Release\\winintSV.pdb" ascii //weight: 3
        $x_3_2 = "C:\\Documents and Settings\\JohnDoe\\Desktop\\BrowserUpdate.lnk" ascii //weight: 3
        $x_2_3 = "\\CryptServiceMessage\\Message.txt" ascii //weight: 2
        $x_2_4 = "ApiCryptServiceMessage.exe" ascii //weight: 2
        $x_2_5 = "WinCryptService.exe" ascii //weight: 2
        $x_1_6 = "winintSV.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_PTB_2147949671_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.PTB!MTB"
        threat_id = "2147949671"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {80 f1 4d 88 0a 42 8a 02 8a c8 84 c0 75}  //weight: 3, accuracy: High
        $x_3_2 = {66 31 14 41 40 3b 44 24 08 72}  //weight: 3, accuracy: High
        $x_2_3 = "[+] Payload decrypted successfully (%u bytes)" wide //weight: 2
        $x_2_4 = "[!] ExecutePayload called more than once!" wide //weight: 2
        $x_1_5 = "[!] Decrypted payload is empty, cannot execute." wide //weight: 1
        $x_1_6 = "[*] Resolving BCrypt functions by hash" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_SA_2147957739_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.SA"
        threat_id = "2147957739"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "get_ActivatePong" ascii //weight: 1
        $x_1_2 = "get_SslClient" ascii //weight: 1
        $x_1_3 = "get_TcpClient" ascii //weight: 1
        $x_1_4 = "get_SendSync" ascii //weight: 1
        $x_1_5 = "get_IsConnected" ascii //weight: 1
        $x_1_6 = "set_UseShellExecute" ascii //weight: 1
        $x_1_7 = "Pastebin" ascii //weight: 1
        $x_1_8 = "Select * from AntivirusProduct" ascii //weight: 1
        $x_1_9 = "Stub.exe" ascii //weight: 1
        $x_1_10 = "timeout 3 > NUL" ascii //weight: 1
        $x_1_11 = "/c schtasks /create /f /sc onlogon /rl highest /tn " ascii //weight: 1
        $x_1_12 = "\\nuR\\noisreVtnerruC\\swodniW\\tfosorciM\\erawtfoS" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (8 of ($x*))
}

rule Trojan_Win32_AsyncRAT_SB_2147957741_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.SB"
        threat_id = "2147957741"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "151"
        strings_accuracy = "High"
    strings:
        $x_100_1 = {bf eb 1e 56 fb cd 97 3b b2 19 02 24 30 a5 78 43 00 3d 56 44 d2 1e 62 b9 d4 f1 80 e7 e6 c3 39 41}  //weight: 100, accuracy: High
        $x_50_2 = {00 00 00 0d 53 00 48 00 41 00 32 00 35 00 36 00 00}  //weight: 50, accuracy: High
        $x_50_3 = {09 50 00 6f 00 6e 00 67 00 00}  //weight: 50, accuracy: High
        $x_1_4 = "pastebin" ascii //weight: 1
        $x_1_5 = "pong" ascii //weight: 1
        $x_1_6 = "Stub.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_100_*) and 1 of ($x_50_*) and 1 of ($x_1_*))) or
            ((1 of ($x_100_*) and 2 of ($x_50_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_SB_2147957741_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.SB"
        threat_id = "2147957741"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "AsyncClient" ascii //weight: 1
        $x_1_2 = "masterKey can not be null or empty" ascii //weight: 1
        $x_1_3 = "schtasks /create /f /sc onlogon /rl highest" ascii //weight: 1
        $x_1_4 = {bf eb 1e 56 fb cd 97 3b b2 19}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_SX_2147961407_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.SX!MTB"
        threat_id = "2147961407"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {59 5a 02 18 8b 4c 24 ?? 89 fa 80 c3 2a 0f b6 c3}  //weight: 20, accuracy: Low
        $x_10_2 = {89 de 31 c0 f3 a4 8d b2 ?? ?? ?? ?? ?? ?? ?? ?? ?? 89 d7 f3 aa 89 f7 b9 ?? ?? ?? ?? 8d 74 24 ?? f3 a4 89 d7}  //weight: 10, accuracy: Low
        $x_5_3 = {0f 95 c3 89 d9 01 d9 00 db 8b 54 24 ?? 01 d5 39 ef 0f 42 ef 84 c0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_SKIP_2147967039_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT.SKIP!MTB"
        threat_id = "2147967039"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8d 45 cc c6 45 cb 00 33 d2 2b d8 0f 1f 40 00 8d 45 cc 03 c2 42 8a 0c 03 8a 00 32 c1 0a 45 cb 88 45 cb 83 fa 20 72}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_2147982334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "schtasks" wide //weight: 5
        $x_5_2 = "/create /f" wide //weight: 5
        $x_10_3 = "\\AppData\\Roaming\\svchost.exe" wide //weight: 10
        $x_7_4 = "/sc onlogon" wide //weight: 7
        $x_5_5 = "/rl highest" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_2147982334_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "bitsadmin.exe" wide //weight: 10
        $x_10_2 = "https://droomsoft.com/wp-admin/images/information3.txt" wide //weight: 10
        $x_10_3 = "\\AppData\\Local\\TempVB" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_2147982334_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "52"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/sc onlogon" wide //weight: 10
        $x_10_4 = "/rl highest" wide //weight: 10
        $x_10_5 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 [0-22] 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 10, accuracy: Low
        $x_2_6 = {2f 00 74 00 6e 00 20 00 [0-1] 47 00 6f 00 6f 00 67 00 6c 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00}  //weight: 2, accuracy: Low
        $x_2_7 = {2f 00 74 00 6e 00 20 00 [0-1] 62 00 72 00 6f 00 77 00 73 00 65 00 72 00 5f 00 61 00 73 00 73 00 69 00 73 00 74 00 61 00 6e 00 74 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_2147982334_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "72"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/c schtasks" wide //weight: 10
        $x_10_3 = "/create" wide //weight: 10
        $x_10_4 = "/sc onlogon" wide //weight: 10
        $x_10_5 = "/rl highest" wide //weight: 10
        $x_10_6 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 [0-17] 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 10, accuracy: Low
        $x_10_7 = "exit" wide //weight: 10
        $x_2_8 = {2f 00 74 00 6e 00 20 00 [0-1] 57 00 61 00 6e 00 6e 00 61 00 63 00 72 00 79 00}  //weight: 2, accuracy: Low
        $x_2_9 = {2f 00 74 00 6e 00 20 00 [0-1] 63 00 76 00 62 00}  //weight: 2, accuracy: Low
        $x_2_10 = {2f 00 74 00 6e 00 20 00 [0-1] 77 00 61 00 64 00 70 00 61 00 64 00}  //weight: 2, accuracy: Low
        $x_2_11 = {2f 00 74 00 6e 00 20 00 [0-6] 65 00 55 00 70 00 64 00 61 00 74 00 65 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((7 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_2147982334_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "55"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/RL HIGHEST" wide //weight: 10
        $x_10_4 = "/sc minute" wide //weight: 10
        $x_10_5 = "/mo 1" wide //weight: 10
        $x_2_6 = {2f 00 74 00 6e 00 20 00 [0-1] 73 00 6f 00 66 00 74 00}  //weight: 2, accuracy: Low
        $x_2_7 = "/tn NIKService" wide //weight: 2
        $x_3_8 = {2f 00 74 00 72 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 73 00 6f 00 66 00 74 00}  //weight: 3, accuracy: Low
        $x_3_9 = {2f 00 74 00 72 00 20 00 [0-30] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 4e 00 65 00 74 00 77 00 6f 00 72 00 6b 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00 [0-1] 20 00 2d 00 2d 00 72 00 65 00 73 00 69 00 6c 00 69 00}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((5 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_2147982334_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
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
        $x_2_5 = "/tn host" wide //weight: 2
        $x_2_6 = "/tn 2mic.my" wide //weight: 2
        $x_2_7 = "/tn Opera GX Updater" wide //weight: 2
        $x_2_8 = "/tn https://slotcatalog.co" wide //weight: 2
        $x_2_9 = "/tn shadiar.co" wide //weight: 2
        $x_2_10 = "/tn lensflow" wide //weight: 2
        $x_2_11 = "/tn Quasar Client Startup" wide //weight: 2
        $x_2_12 = "/tn https://champion-casino-pzy.buzz/" wide //weight: 2
        $x_2_13 = "/tn flash" wide //weight: 2
        $x_2_14 = "/tn ThunderBird" wide //weight: 2
        $x_2_15 = "/tn StorageHealth_Logon_Init" wide //weight: 2
        $x_2_16 = "/tn https://138club.co/" wide //weight: 2
        $x_2_17 = "/tn ChromeUpdate" wide //weight: 2
        $x_3_18 = {2f 00 74 00 72 00 20 00 [0-23] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 53 00 75 00 62 00 44 00 69 00 72 00 5c 00 75 00 73 00 62 00 6d 00 6f 00 75 00 73 00 65 00 2e 00 65 00 78 00 65 00 5c 00 22 00}  //weight: 3, accuracy: Low
        $x_3_19 = {2f 00 74 00 72 00 20 00 [0-23] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 43 00 68 00 72 00 6f 00 6d 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 2e 00 65 00 78 00 65 00 22 00}  //weight: 3, accuracy: Low
        $x_3_20 = {2f 00 74 00 72 00 20 00 [0-23] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00 22 00}  //weight: 3, accuracy: Low
        $x_3_21 = {2f 00 74 00 72 00 20 00 [0-23] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 73 00 68 00 61 00 64 00 69 00 61 00 72 00 2e 00 63 00 6f 00 2e 00 65 00 78 00 65 00 22 00}  //weight: 3, accuracy: Low
        $x_3_22 = {2f 00 74 00 72 00 20 00 [0-23] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 32 00 6d 00 69 00 63 00 2e 00 6d 00 79 00 2e 00 65 00 78 00 65 00 22 00}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 3 of ($x_3_*) and 13 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_3_*) and 12 of ($x_2_*))) or
            ((1 of ($x_10_*) and 5 of ($x_3_*) and 10 of ($x_2_*))) or
            ((2 of ($x_10_*) and 13 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_3_*) and 11 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_3_*) and 10 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_3_*) and 8 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_3_*) and 7 of ($x_2_*))) or
            ((2 of ($x_10_*) and 5 of ($x_3_*) and 5 of ($x_2_*))) or
            ((3 of ($x_10_*) and 8 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_3_*) and 6 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_3_*) and 5 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 5 of ($x_3_*))) or
            ((4 of ($x_10_*) and 3 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_2147982334_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/sc onlogon" wide //weight: 10
        $x_10_4 = "/rl highest" wide //weight: 10
        $x_2_5 = {2f 00 74 00 6e 00 20 00 [0-1] 47 00 6f 00 6f 00 67 00 6c 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00}  //weight: 2, accuracy: Low
        $x_2_6 = {2f 00 74 00 6e 00 20 00 [0-1] 63 00 76 00 62 00 70 00}  //weight: 2, accuracy: Low
        $x_2_7 = {2f 00 74 00 6e 00 20 00 [0-1] 63 00 76 00 62 00 6e 00}  //weight: 2, accuracy: Low
        $x_2_8 = {2f 00 74 00 6e 00 20 00 [0-1] 73 00 76 00 63 00 68 00 6f 00 73 00 74 00}  //weight: 2, accuracy: Low
        $x_2_9 = {2f 00 74 00 6e 00 20 00 [0-1] 73 00 74 00 61 00 72 00 74 00 75 00 70 00 63 00 6d 00 70 00 2e 00 65 00 78 00 65 00}  //weight: 2, accuracy: Low
        $x_2_10 = {2f 00 74 00 6e 00 20 00 [0-1] 45 00 67 00 5a 00 6a 00 61 00 48 00 4a 00 76 00 62 00 57 00 55 00 79 00 43 00 51 00 67 00 41 00 45 00 45 00 55 00 59 00 4f 00 52 00 69 00 41 00 42 00 44 00 49 00 48 00 43 00 41 00 45 00 51 00 41 00 42 00 69 00 41 00 42 00 44 00 49 00 4e 00 43 00 41 00 49 00 51 00 4c 00 68 00 69 00 76 00 41 00 52 00 6a 00 48 00 41 00 52 00 69 00 41 00 42 00 44 00 49 00 48 00 43 00 41 00 4d 00 51 00 41 00 42 00 69 00 41 00 42 00 44 00 49 00 48 00 43 00 41 00 51 00 51 00 41 00 42 00 69 00 41 00 42 00 44 00 49 00 48 00 43 00 41 00 55 00 51 00 41 00 42 00 69 00 41 00 42 00 44 00 49 00 48 00}  //weight: 2, accuracy: Low
        $x_2_11 = {2f 00 74 00 6e 00 20 00 [0-1] 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 20 00 42 00 6f 00 6f 00 74 00 20 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00}  //weight: 2, accuracy: Low
        $x_2_12 = {2f 00 74 00 6e 00 20 00 [0-1] 77 00 61 00 64 00 70 00 61 00 64 00}  //weight: 2, accuracy: Low
        $x_2_13 = {2f 00 74 00 6e 00 20 00 [0-1] 51 00 75 00 61 00 73 00 61 00 72 00 20 00 43 00 6c 00 69 00 65 00 6e 00 74 00 20 00 53 00 74 00 61 00 72 00 74 00 75 00 70 00}  //weight: 2, accuracy: Low
        $x_2_14 = {2f 00 74 00 6e 00 20 00 [0-1] 57 00 61 00 6e 00 6e 00 61 00 63 00 72 00 79 00}  //weight: 2, accuracy: Low
        $x_2_15 = {2f 00 74 00 6e 00 20 00 [0-1] 68 00 74 00 74 00 70 00 73 00 3a 00 2f 00 2f 00 37 00 6d 00 76 00 6e 00 2e 00 63 00 63 00}  //weight: 2, accuracy: Low
        $x_3_16 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 77 00 61 00 64 00 70 00 61 00 64 00 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
        $x_3_17 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
        $x_3_18 = {2f 00 74 00 72 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 53 00 75 00 62 00 44 00 69 00 72 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_19 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 57 00 61 00 6e 00 6e 00 61 00 63 00 72 00 79 00 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
        $x_3_20 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 47 00 6f 00 6f 00 67 00 6c 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
        $x_3_21 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 63 00 76 00 62 00 70 00 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
        $x_3_22 = {2f 00 74 00 72 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 53 00 75 00 62 00 44 00 69 00 72 00 5c 00 43 00 6c 00 69 00 65 00 6e 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_23 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 63 00 76 00 62 00 6e 00 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
        $x_3_24 = {2f 00 74 00 72 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_25 = {2f 00 74 00 72 00 20 00 [0-1] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 24 00 24 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 24 00 24 00 5c 00 2b 00 2b 00 5f 00 5f 00 2b 00 2b 00 2b 00 2b 00 5f 00 5f 00 69 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_26 = {2f 00 74 00 72 00 20 00 [0-1] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_27 = {2f 00 74 00 72 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 43 00 4d 00 50 00 5f 00 41 00 70 00 70 00 6c 00 69 00 63 00 61 00 74 00 69 00 6f 00 6e 00 73 00 5c 00 63 00 6c 00 69 00 65 00 6e 00 74 00 63 00 6d 00 70 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((8 of ($x_3_*) and 11 of ($x_2_*))) or
            ((9 of ($x_3_*) and 9 of ($x_2_*))) or
            ((10 of ($x_3_*) and 8 of ($x_2_*))) or
            ((11 of ($x_3_*) and 6 of ($x_2_*))) or
            ((12 of ($x_3_*) and 5 of ($x_2_*))) or
            ((1 of ($x_10_*) and 5 of ($x_3_*) and 10 of ($x_2_*))) or
            ((1 of ($x_10_*) and 6 of ($x_3_*) and 9 of ($x_2_*))) or
            ((1 of ($x_10_*) and 7 of ($x_3_*) and 7 of ($x_2_*))) or
            ((1 of ($x_10_*) and 8 of ($x_3_*) and 6 of ($x_2_*))) or
            ((1 of ($x_10_*) and 9 of ($x_3_*) and 4 of ($x_2_*))) or
            ((1 of ($x_10_*) and 10 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 11 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 12 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_3_*) and 11 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_3_*) and 10 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_3_*) and 8 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_3_*) and 7 of ($x_2_*))) or
            ((2 of ($x_10_*) and 5 of ($x_3_*) and 5 of ($x_2_*))) or
            ((2 of ($x_10_*) and 6 of ($x_3_*) and 4 of ($x_2_*))) or
            ((2 of ($x_10_*) and 7 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 8 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 9 of ($x_3_*))) or
            ((3 of ($x_10_*) and 8 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_3_*) and 6 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_3_*) and 5 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 5 of ($x_3_*))) or
            ((4 of ($x_10_*) and 3 of ($x_2_*))) or
            ((4 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_2147982334_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Tvyalner.xsd" wide //weight: 3
        $x_3_2 = "StockTicker.Properties.Resources.resources" ascii //weight: 3
        $x_2_3 = "F_Patmutyun" wide //weight: 2
        $x_2_4 = "NORUTYUN: Shukan Tatanvum e!" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_AsyncRAT_2147982334_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HellOX.Agent.Plugins" ascii //weight: 3
        $x_3_2 = "HellOX.Agent.Helper" ascii //weight: 3
        $x_3_3 = "HellOX.Agent.exe" ascii //weight: 3
        $x_2_4 = "DownloadAndExecuteInternal" ascii //weight: 2
        $x_2_5 = "Unknown MessagePack type: 0x{0:X2}" wide //weight: 2
        $x_2_6 = "LaunchProcessInActiveUserSession" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_AsyncRAT_2147982334_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AsyncRAT!atmn"
        threat_id = "2147982334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AsyncRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "crypter did not fill the placeholders" ascii //weight: 3
        $x_3_2 = "\\Microsoft\\Windows\\Scheduled\\Maintenance_51C841" ascii //weight: 3
        $x_3_3 = "defender: MpCmdRun NOT found (C:\\Program Files\\Windows Defender\\MpCmdRun.exe and \\Platform\\*\\MpCmdRun.exe)" ascii //weight: 3
        $x_3_4 = "schtasks /Create: cErr=%v cOut=%s" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

