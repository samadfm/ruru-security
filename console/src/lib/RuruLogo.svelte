<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  interface Props {
    size?: number;
  }

  let { size = 32 }: Props = $props();
</script>

<svg
  xmlns="http://www.w3.org/2000/svg"
  viewBox="0 0 64 64"
  width={size}
  height={size}
  class="ruru-logo-svg"
  role="img"
  aria-label="Ruru"
>
  <rect x="3" y="3" width="58" height="58" rx="15" fill="#102030" stroke="#22c55e" stroke-width="3.5" />
  <path d="M13 15 L25 22 L39 22 L51 15 L48 35 C47 46 40 53 32 55 C24 53 17 46 16 35 Z" fill="#1d6f7a" />
  <circle cx="24" cy="33" r="8.5" fill="#0d1824" stroke="#e7eef5" stroke-width="2" />
  <circle cx="40" cy="33" r="8.5" fill="#0d1824" stroke="#e7eef5" stroke-width="2" />
  <circle cx="24" cy="33" r="5" fill="#f59e0b" />
  <circle cx="40" cy="33" r="5" fill="#f59e0b" />
  <circle cx="24" cy="33" r="2.4" fill="#0b131e" />
  <circle cx="40" cy="33" r="2.4" fill="#0b131e" />
  <circle cx="25.6" cy="31.2" r="1.1" fill="#ffffff" />
  <circle cx="41.6" cy="31.2" r="1.1" fill="#ffffff" />
  <path d="M32 35 L36.5 41.5 L32 46 L27.5 41.5 Z" fill="#fbbf24" />
  <path d="M23 48.5 L32 52.5 L41 48.5" fill="none" stroke="#9ad8e0" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" />
</svg>
