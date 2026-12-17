import { HttpError, json, body, text } from './http.js';

// Перевірка допустимих значень
function choice(value, allowed) {
  if (!allowed.includes(value)) {
    throw new HttpError(400, 'Invalid value');
  }

  return value;
}

// Перевірка даних проєктів і завдань
async function values(db, table, data, owner) {
  const description = text(
    data.description ?? '',
    2000,
    false
  );

  if (table === 'projects') {
    return [
      text(data.name, 100),
      description
    ];
  }

  const project = data.project_id ?? data.projectId ?? null;

  // Перевірка власника проєкту
  if (project !== null) {
    if (typeof project !== 'string' || !project.trim()) {
      throw new HttpError(400, 'Invalid project');
    }

    const row = await db.prepare(
      'SELECT id FROM projects WHERE id = ? AND owner_id = ?'
    )
      .bind(project, owner)
      .first();

    if (!row) {
      throw new HttpError(404, 'Project not found');
    }
  }

  return [
    text(data.title, 150),
    description,
    choice(
      data.status ?? 'todo',
      ['todo', 'in_progress', 'done']
    ),
    choice(
      data.priority ?? 'medium',
      ['low', 'medium', 'high']
    ),
    project,
  ];
}

// Обробка захищених маршрутів
export async function resourceRoute(request, db, path, owner) {
  if (!owner) {
    throw new HttpError(401, 'Unauthorized');
  }

  const match = path.match(
    /^\/api\/(tasks|projects)(?:\/([^/]+))?\/?$/
  );

  if (!match) {
    throw new HttpError(404, 'Not found');
  }

  const [, table, id] = match;
  const method = request.method;

  const fields = table === 'projects'
    ? ['name', 'description']
    : ['title', 'description', 'status', 'priority', 'projectId'];

  const columns = table === 'projects'
    ? 'id, name, description, createdAt, updatedAt'
    : 'id, title, description, status, priority, projectId AS project_id, createdAt, updatedAt';

  // GET — отримання списку власних записів
  if (method === 'GET' && !id) {
    const { results } = await db.prepare(`
      SELECT ${columns}
      FROM ${table}
      WHERE owner_id = ?
      ORDER BY createdAt DESC, id DESC
    `)
      .bind(owner)
      .all();

    return json(results);
  }

  // GET — отримання окремого запису
  if (method === 'GET' && id) {
    const row = await db.prepare(`
      SELECT ${columns}
      FROM ${table}
      WHERE id = ? AND owner_id = ?
    `)
      .bind(id, owner)
      .first();

    if (!row) {
      throw new HttpError(404, 'Not found');
    }

    return json(row);
  }

  // POST — створення нового запису
  if (method === 'POST' && !id) {
    const v = await values(
      db,
      table,
      await body(request),
      owner
    );

    const now = new Date().toISOString();

    const keys = [
      'id',
      ...fields,
      'owner_id',
      'createdAt',
      'updatedAt'
    ];

    const marks = keys.map(() => '?').join(', ');

    const row = await db.prepare(`
      INSERT INTO ${table} (${keys.join(', ')})
      VALUES (${marks})
      RETURNING ${columns}
    `)
      .bind(
        crypto.randomUUID(),
        ...v,
        owner,
        now,
        now
      )
      .first();

    return json(row, 201);
  }

  // PUT — редагування власного запису
  if (method === 'PUT' && id) {
    const v = await values(
      db,
      table,
      await body(request),
      owner
    );

    const changes = fields
      .map(f => `${f} = ?`)
      .join(', ');

    const row = await db.prepare(`
      UPDATE ${table}
      SET ${changes}, updatedAt = ?
      WHERE id = ? AND owner_id = ?
      RETURNING ${columns}
    `)
      .bind(
        ...v,
        new Date().toISOString(),
        id,
        owner
      )
      .first();

    if (!row) {
      throw new HttpError(404, 'Not found');
    }

    return json(row);
  }

  // DELETE — видалення власного запису
  if (method === 'DELETE' && id) {

    // Заборона видалення проєкту із завданнями
    if (table === 'projects') {
      const task = await db.prepare(`
        SELECT id
        FROM tasks
        WHERE projectId = ? AND owner_id = ?
        LIMIT 1
      `)
        .bind(id, owner)
        .first();

      if (task) {
        throw new HttpError(409, 'Project is not empty');
      }
    }

    const result = await db.prepare(`
      DELETE FROM ${table}
      WHERE id = ? AND owner_id = ?
    `)
      .bind(id, owner)
      .run();

    if (!result.meta.changes) {
      throw new HttpError(404, 'Not found');
    }

    return json({ ok: true });
  }

  throw new HttpError(405, 'Method not allowed');
}