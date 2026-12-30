import { getPermalink } from './utils/permalinks';

export const headerData = {
  links: [
    {
      text: 'Detection',
      href: getPermalink('/#features'),
    },
    {
      text: 'MFASE Simulator',
      href: getPermalink('/simulator'),
    },
    {
      text: 'Architecture',
      href: getPermalink('/architecture'),
    },
    {
      text: 'GitHub',
      href: 'https://github.com/pushkarreddyy/radioguard',
      target: '_blank',
    },
  ],
  actions: [
    {
      text: 'Release APK',
      href: 'https://github.com/pushkarreddyy/radioguard/releases/tag/v1.0.0',
      target: '_blank',
    },
  ],
};

export const footerData = {
  links: [
    {
      title: 'Application',
      links: [
        { text: 'Detection Vectors', href: getPermalink('/#features') },
        { text: 'MFASE Simulator', href: getPermalink('/simulator') },
        { text: 'Architecture & Security', href: getPermalink('/architecture') },
      ],
    },
    {
      title: 'Android Build',
      links: [
        { text: 'v1.0.0 Debug APK', href: 'https://github.com/pushkarreddyy/radioguard/releases/tag/v1.0.0' },
        { text: 'Verification Suite (14/14)', href: 'https://github.com/pushkarreddyy/radioguard/actions/workflows/ci.yml' },
      ],
    },
    {
      title: 'Repository',
      links: [
        { text: 'Source Code (Apache-2.0)', href: 'https://github.com/pushkarreddyy/radioguard' },
        { text: 'AnomalyEngine.kt', href: 'https://github.com/pushkarreddyy/radioguard/blob/main/app/src/main/java/com/security/radioguard/engine/AnomalyEngine.kt' },
      ],
    },
  ],
  secondaryLinks: [
    { text: 'Apache-2.0 License', href: 'https://github.com/pushkarreddyy/radioguard/blob/main/LICENSE' },
  ],
  socialLinks: [
    { ariaLabel: 'Github', icon: 'tabler:brand-github', href: 'https://github.com/pushkarreddyy/radioguard' },
  ],
  footNote: `
    Maintained by <a class="text-blue-600 underline dark:text-muted" href="https://github.com/pushkarreddyy">@pushkarreddyy</a> · Open-source Android Cellular Security (Apache-2.0)
  `,
};
