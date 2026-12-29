// SPDX-License-Identifier: AGPL-3.0-only
import { mount } from 'svelte';
import { initTrustedTypesPolicy } from './lib/trustedTypes';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/inter/700.css';
import './styles/glass.css';
import './styles/legacy-bridge.css';
import App from './App.svelte';

initTrustedTypesPolicy();

const target = document.getElementById('app');

if (target === null) {
  throw new Error('Root mount element #app was not found.');
}

mount(App, { target });
