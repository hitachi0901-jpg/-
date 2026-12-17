import os, json, plistlib, hashlib, subprocess, datetime, pathlib

def gh(*args):
    return subprocess.check_output(['gh', *args], text=True).strip()
repo = os.environ['GITHUB_REPOSITORY']
base = f'https://github.com/{repo}'
plist = plistlib.loads(pathlib.Path('Payload/MangaCloud.app/Info.plist').read_bytes())
version = plist['CFBundleShortVersionString']
build = plist['CFBundleVersion']
bundle = plist['CFBundleIdentifier']
tag = f'v{version}-b{build}'
ipa = pathlib.Path('MangaCloud.ipa')
icon = pathlib.Path('Sources/Assets.xcassets/AppIcon.appiconset/AppIcon.png')
# Never replace an already released version: bump project.yml for every update.
if subprocess.run(['gh','release','view',tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
    print(f'{tag} already exists; increment version/build in project.yml to publish a new update.')
    raise SystemExit(0)
url = f'{base}/releases/download/{tag}/MangaCloud.ipa'
iconurl = f'{base}/releases/download/{tag}/AppIcon.png'
date = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
v = dict(version=version,buildVersion=build,date=date,downloadURL=url,size=ipa.stat().st_size,minOSVersion=plist.get('MinimumOSVersion','17.0'),sha256=hashlib.sha256(ipa.read_bytes()).hexdigest(),localizedDescription='Manga Cloud update')
app = dict(name='Manga Cloud',bundleIdentifier=bundle,developerName='Manga Cloud',subtitle='Personal manga reader',localizedDescription='Read manga stored in pCloud.',iconURL=iconurl,versions=[v],version=version,versionDate=date,downloadURL=url,size=v['size'],appPermissions={'entitlements':[],'privacy':{}})
source = dict(name='Manga Cloud Updates',identifier=bundle+'.source',sourceURL=f'{base}/releases/latest/download/source.json',iconURL=iconurl,apps=[app],news=[])
pathlib.Path('source.json').write_text(json.dumps(source,ensure_ascii=False,indent=2))
# Draft first, then publish all assets together; immutable version-specific IPA URL.
gh('release','create',tag,str(ipa),str(icon),'source.json','--draft','--target',os.environ['GITHUB_SHA'],'--title',f'Manga Cloud {version} ({build})','--notes','Personal manga reader update.')
gh('release','edit',tag,'--draft=false','--latest')
