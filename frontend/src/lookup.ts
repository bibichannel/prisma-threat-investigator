// Manual lookup links for an indicator, opened in a new tab.
import type {IocType} from './api';

const enc = encodeURIComponent;
export const LOOKUP: Partial<Record<IocType, (v: string) => [string, string][]>> = {
  domain: v => [['VirusTotal', `https://www.virustotal.com/gui/domain/${v}`], ['urlscan', `https://urlscan.io/search/#${v}`],
    ['Talos', `https://talosintelligence.com/reputation_center/lookup?search=${v}`], ['PAN URL', `https://urlfiltering.paloaltonetworks.com/query/?url=${v}`]],
  ip: v => [['VirusTotal', `https://www.virustotal.com/gui/ip-address/${v}`], ['AbuseIPDB', `https://www.abuseipdb.com/check/${v}`],
    ['GreyNoise', `https://viz.greynoise.io/ip/${v}`], ['Shodan', `https://www.shodan.io/host/${v}`]],
  hash: v => [['VirusTotal', `https://www.virustotal.com/gui/file/${v}`], ['MalwareBazaar', `https://bazaar.abuse.ch/browse.php?search=sha256%3A${v}`]],
  url: v => [['URLhaus', `https://urlhaus.abuse.ch/browse.php?search=${enc(v)}`], ['urlscan', `https://urlscan.io/search/#${enc(v)}`]],
};
