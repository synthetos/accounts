import regular from '../fonts/IBMPlexSans-Regular-Latin1.woff2';
import semibold from '../fonts/IBMPlexSans-SemiBold-Latin1.woff2';
import bold from '../fonts/IBMPlexSans-Bold-Latin1.woff2';
import { createApp } from './app.ts';

// The default export is HTTP only; RunEntrypoint is the sole named RPC capability.
export default createApp({ fonts: { 400: regular, 600: semibold, 700: bold } });

export { RunEntrypoint } from './entrypoints.ts';
