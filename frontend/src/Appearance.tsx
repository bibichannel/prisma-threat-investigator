import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {ComputerDesktopIcon, MoonIcon, SunIcon} from '@heroicons/react/24/outline';

const OPTIONS = [
  {value: 'system', label: 'System', icon: ComputerDesktopIcon},
  {value: 'light', label: 'Light', icon: SunIcon},
  {value: 'dark', label: 'Dark', icon: MoonIcon},
] as const;
export type Appearance = (typeof OPTIONS)[number]['value'];

const KEY = 'pti.appearance';  // also read in index.html, before the first paint

export const savedAppearance = (): Appearance =>
  OPTIONS.find(o => o.value === localStorage.getItem(KEY))?.value ?? 'system';
export const saveAppearance = (a: Appearance) => localStorage.setItem(KEY, a);

export function AppearanceSwitch({value, onChange}: {value: Appearance; onChange: (a: Appearance) => void}) {
  return (
    <SegmentedControl label="Appearance" size="sm" layout="fill" value={value} onChange={v => onChange(v as Appearance)}>
      {OPTIONS.map(({value: v, label, icon: Icon}) => (
        <SegmentedControlItem key={v} value={v} label={label} isLabelHidden icon={<Icon width={16} height={16} />} />
      ))}
    </SegmentedControl>
  );
}
