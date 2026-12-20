import 'dotenv/config';
import { createApp } from './app.js';

const PORT = Number(process.env.PORT) || 3000;
const app = createApp();

app.listen(PORT, () => {
  console.log(`Server API berjalan di http://localhost:${PORT}`);
});
