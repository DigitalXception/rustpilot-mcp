# Disposable, file-free UIA target. No clipboard operations or save prompts.
param([Parameter(Mandatory)][Guid]$RunId)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object Windows.Forms.Form
$form.Text = "Rustpilot scratch $RunId"
$form.StartPosition = 'CenterScreen'
$form.Width = 640
$form.Height = 360
$form.TopMost = $true
$label = New-Object Windows.Forms.Label
$label.Text = 'Stage one scratch editor'
$label.Dock = 'Top'
$editor = New-Object Windows.Forms.TextBox
$editor.Multiline = $true
$editor.Dock = 'Fill'
$editor.AccessibleName = 'Stage one input'
# The 2.4.6 text tier may omit native TextBoxes without ValuePattern.
# Require a separate, named UIA action beyond the window chrome.
$button = New-Object Windows.Forms.Button
$button.Text = 'Stage one UIA button'
$button.Dock = 'Top'
$button.TabStop = $false
$form.Controls.Add($editor)
$form.Controls.Add($button)
$form.Controls.Add($label)
$form.Add_Shown({
    $form.Activate()
    $null = $editor.Focus()
    [Console]::WriteLine('{0} {1}', $form.Handle.ToInt64(), $editor.Handle.ToInt64())
})
# Also close if the test process is interrupted.
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 120000
$timer.Add_Tick({ $form.Close() })
$timer.Start()
try { [Windows.Forms.Application]::Run($form) }
finally { $timer.Dispose(); $form.Dispose() }
