export type HexShieldThemeId =
  | 'cyber-ops'
  | 'midnight-matrix'
  | 'crimson-soc'
  | 'arctic-daylight';

export interface ThemeOption {
  id: HexShieldThemeId;
  name: string;
  subtitle: string;
  mode: 'dark' | 'light';
  swatches: [string, string, string]; // bg, surface, accent
}

export const THEME_OPTIONS: ThemeOption[] = [
  {
    id: 'cyber-ops',
    name: 'Cyber Ops',
    subtitle: 'Obsidian & Electric Cyan',
    mode: 'dark',
    swatches: ['#070b12', '#0d1320', '#38bdf8'],
  },
  {
    id: 'midnight-matrix',
    name: 'Midnight Matrix',
    subtitle: 'Noir Terminal & Phosphor Emerald',
    mode: 'dark',
    swatches: ['#040a07', '#0a1510', '#34d399'],
  },
  {
    id: 'crimson-soc',
    name: 'Crimson SOC',
    subtitle: 'Tactical Slate & Ember Pulse',
    mode: 'dark',
    swatches: ['#0b080f', '#15101c', '#fb7185'],
  },
  {
    id: 'arctic-daylight',
    name: 'Arctic Daylight',
    subtitle: 'Clean Enterprise Light',
    mode: 'light',
    swatches: ['#f3f6fb', '#ffffff', '#0284c7'],
  },
];
