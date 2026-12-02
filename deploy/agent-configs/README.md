# Signed Agent configuration catalog

`New-AgentConfig.ps1` writes digest-named `.yaml` artifacts and `.json` manifests here.
Only the YAML artifact is mounted into Center. Register the manifest through the Owner API,
then enqueue it for one Agent. Do not place credentials or local trust/storage paths here.
