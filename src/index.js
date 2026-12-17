import { HttpError, json } from './http.js';
import { authRoute, currentUser } from './auth.js';
import { resourceRoute } from './resources.js';

export default {
  async fetch(request, env) {
    try {
      const path = new URL(request.url).pathname;

      // Перевірка доступності сервера
      if (path === '/api/health' && request.method === 'GET') {
        return json({ ok: true });
      }

      // Маршрути автентифікації
      if (path.startsWith('/api/auth/')) {
        return await authRoute(request, env.DB, path);
      }

      // Захищені маршрути завдань і проєктів
      if (/^\/api\/(tasks|projects)(?:\/|$)/.test(path)) {
        const user = await currentUser(request, env.DB);

        return await resourceRoute(
          request,
          env.DB,
          path,
          user.id
        );
      }

      return json({ error: 'Not found' }, 404);

    } catch (error) {
      if (error instanceof HttpError) {
        return json(
          { error: error.message },
          error.status
        );
      }

      console.error('Request failed', error.name);

      return json({
        error: 'Internal server error'
      }, 500);
    }
  },
};