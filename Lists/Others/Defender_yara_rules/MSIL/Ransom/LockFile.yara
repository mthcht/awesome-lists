rule Ransom_MSIL_LockFile_PDZ_2147943903_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/LockFile.PDZ!MTB"
        threat_id = "2147943903"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "LockFile"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Your Files Have Been Encrypted" wide //weight: 3
        $x_3_2 = "is locked and could not be encrypted" wide //weight: 3
        $x_2_3 = "Once you have made payment, you will be sent a decryptor" wide //weight: 2
        $x_2_4 = "Do not bother trying to decrypt the files on your own" wide //weight: 2
        $x_1_5 = "If you wish to learn more, look for a README.txt on your desktop" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_MSIL_LockFile_AMTB_2147966847_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/LockFile!AMTB"
        threat_id = "2147966847"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "LockFile"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "NyanWare.Properties.Resources" ascii //weight: 2
        $x_2_2 = "NyanWare.pdb" ascii //weight: 2
        $x_1_3 = "get_bitcoin" ascii //weight: 1
        $x_1_4 = " OOPS! ALL YOUR FILES ARE ENCRYPTED!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Ransom_MSIL_LockFile_SX_2147968170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/LockFile.SX!MTB"
        threat_id = "2147968170"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "LockFile"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "70"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Ransomware.exe" ascii //weight: 30
        $x_20_2 = "your important files are encrypted!" ascii //weight: 20
        $x_10_3 = "Send {0} USD in Bitcoin" ascii //weight: 10
        $x_10_4 = "Key accepted. Decrypting files" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_MSIL_LockFile_MLV_2147974127_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/LockFile.MLV!MTB"
        threat_id = "2147974127"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "LockFile"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\PonosDedaRemix.pdb" ascii //weight: 3
        $x_1_2 = "You got it!" ascii //weight: 1
        $x_2_3 = "Fucking Windows" ascii //weight: 2
        $x_2_4 = "ransomLabel" ascii //weight: 2
        $x_2_5 = "Decrypted Password: " ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_MSIL_LockFile_A_2147982404_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/LockFile.A!MTB"
        threat_id = "2147982404"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "LockFile"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Your files have been encrypted and your data has been stolen." wide //weight: 1
        $x_1_2 = "Enter the key to restore your files and data." wide //weight: 1
        $x_1_3 = "=== RECON ===" wide //weight: 1
        $x_1_4 = "=== CREDENTIALS ===" wide //weight: 1
        $x_1_5 = "Google\\Chrome\\User Data" wide //weight: 1
        $x_1_6 = "[firefox] cookies_b64:" wide //weight: 1
        $x_1_7 = "ANTHROPIC_API_KEY" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Ransom_MSIL_LockFile_B_2147983713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:MSIL/LockFile.B!MTB"
        threat_id = "2147983713"
        type = "Ransom"
        platform = "MSIL: .NET intermediate language scripts"
        family = "LockFile"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/grant *S-1-1-0:(OI)(CI)F /t /c /q" wide //weight: 10
        $x_5_2 = "vssadmin delete shadows /all /quiet" wide //weight: 5
        $x_5_3 = "wbadmin delete catalog -quiet" wide //weight: 5
        $x_1_4 = "bcdedit /set {default} recoveryenabled No" wide //weight: 1
        $x_1_5 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" wide //weight: 1
        $x_1_6 = "bcdedit /set {bootmgr} displaybootmenu No" wide //weight: 1
        $x_1_7 = "reagentc /disable" wide //weight: 1
        $x_1_8 = "start \"\" /b cmd /c \"timeout /t 6 /nobreak >nul & del /f /q" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

