Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
agentDir = fso.GetParentFolderName(WScript.ScriptFullName)
pyVenv = fso.BuildPath(fso.GetParentFolderName(agentDir), "backend\.venv\Scripts\pythonw.exe")
If Not fso.FileExists(pyVenv) Then
    pyVenv = "pythonw.exe"
End If
supScript = fso.BuildPath(agentDir, "supervisor.py")
WshShell.CurrentDirectory = agentDir
WshShell.Run """" & pyVenv & """ """ & supScript & """", 0, False
