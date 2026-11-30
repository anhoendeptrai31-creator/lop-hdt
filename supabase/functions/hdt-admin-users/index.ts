import { createClient } from 'npm:@supabase/supabase-js@2';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

const json = (body: unknown, status = 200) => new Response(
  JSON.stringify(body),
  { status, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
);

const validUsername = (value: unknown): value is string =>
  typeof value === 'string' && /^[a-z0-9._-]{3,30}$/.test(value.trim().toLowerCase());

const usernameToEmail = (username: string) => `${username.trim().toLowerCase()}@hdtphero.com`;

const validPassword = (value: unknown): value is string =>
  typeof value === 'string' && value.length >= 12;

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return json({ error: 'Method not allowed.' }, 405);

  try {
    const url = Deno.env.get('SUPABASE_URL');
    const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
    if (!url || !serviceKey) throw new Error('Thiếu cấu hình bí mật của Edge Function.');

    const authorization = req.headers.get('Authorization') || '';
    const token = authorization.replace(/^Bearer\s+/i, '').trim();
    if (!token) return json({ error: 'Bạn cần đăng nhập.' }, 401);

    const admin = createClient(url, serviceKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const { data: authData, error: authError } = await admin.auth.getUser(token);
    if (authError || !authData.user) return json({ error: 'Phiên đăng nhập không hợp lệ.' }, 401);

    const { data: caller, error: callerError } = await admin
      .from('hdt_profiles')
      .select('user_id,username,role,is_active')
      .eq('user_id', authData.user.id)
      .maybeSingle();

    if (callerError || !caller || caller.is_active !== true || caller.role !== 'bcs') {
      return json({ error: 'Chỉ Ban cán sự đang hoạt động mới được quản lý tài khoản.' }, 403);
    }

    const body = await req.json();
    const action = body?.action;

    async function createMemberAccount(item: Record<string, unknown>) {
      const username = typeof item.username === 'string' ? item.username.trim().toLowerCase() : '';
      const fullName = typeof item.full_name === 'string' ? item.full_name.trim() : '';
      const password = item.password;
      const memberId = String(item.member_id ?? '').trim();

      if (!validUsername(username)) throw new Error(`Tên đăng nhập không hợp lệ: ${username || '(trống)'}`);
      if (!fullName) throw new Error(`Thiếu họ tên cho tài khoản ${username}.`);
      if (!validPassword(password)) throw new Error(`Mật khẩu của ${username} phải có ít nhất 12 ký tự.`);
      if (!/^\d+$/.test(memberId)) throw new Error(`Mã thành viên của ${username} không hợp lệ.`);

      const { data: duplicate } = await admin
        .from('hdt_profiles').select('user_id').eq('username', username).maybeSingle();
      if (duplicate) throw new Error(`Tên đăng nhập ${username} đã tồn tại.`);

      const email = usernameToEmail(username);
      const { data: created, error: createError } = await admin.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        user_metadata: { username, full_name: fullName },
      });
      if (createError || !created.user) throw new Error(createError?.message || 'Không tạo được tài khoản Auth.');

      const { error: profileError } = await admin.from('hdt_profiles').insert({
        user_id: created.user.id,
        username,
        full_name: fullName,
        role: 'member',
        member_id: memberId,
        is_active: true,
      });

      if (profileError) {
        await admin.auth.admin.deleteUser(created.user.id);
        throw new Error(profileError.message);
      }
      return { username, user_id: created.user.id, success: true };
    }

    if (action === 'list_users') {
      const { data, error } = await admin
        .from('hdt_profiles')
        .select('user_id,username,full_name,role,member_id,is_active')
        .order('username', { ascending: true });
      if (error) throw error;
      return json({ users: data || [] });
    }

    if (action === 'create_one') {
      const result = await createMemberAccount(body);
      return json({ success: true, user: result });
    }

    if (action === 'create_many') {
      if (!Array.isArray(body.members) || body.members.length < 1 || body.members.length > 100) {
        return json({ error: 'Danh sách phải có từ 1 đến 100 tài khoản.' }, 400);
      }
      const results = [];
      for (const item of body.members) {
        try {
          results.push(await createMemberAccount(item || {}));
        } catch (error) {
          results.push({ username: String(item?.username || ''), success: false, error: error.message });
        }
      }
      return json({ results });
    }

    if (action === 'reset_password') {
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
      if (!validUsername(username) || !validPassword(body.password)) {
        return json({ error: 'Tên đăng nhập hoặc mật khẩu mới không hợp lệ.' }, 400);
      }
      const { data: profile, error } = await admin.from('hdt_profiles')
        .select('user_id').eq('username', username).maybeSingle();
      if (error || !profile) return json({ error: 'Không tìm thấy tài khoản.' }, 404);
      const { error: updateError } = await admin.auth.admin.updateUserById(profile.user_id, { password: body.password });
      if (updateError) throw updateError;
      return json({ success: true });
    }

    if (action === 'set_active') {
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
      if (!validUsername(username) || typeof body.is_active !== 'boolean') {
        return json({ error: 'Dữ liệu khóa/mở khóa không hợp lệ.' }, 400);
      }
      const { data: profile, error } = await admin.from('hdt_profiles')
        .select('user_id,role').eq('username', username).maybeSingle();
      if (error || !profile) return json({ error: 'Không tìm thấy tài khoản.' }, 404);
      if (profile.role === 'bcs') return json({ error: 'Không thể khóa tài khoản Ban cán sự bằng chức năng này.' }, 400);

      const { error: profileUpdateError } = await admin.from('hdt_profiles')
        .update({ is_active: body.is_active }).eq('user_id', profile.user_id);
      if (profileUpdateError) throw profileUpdateError;

      // Khóa phiên đăng nhập ở tầng Auth; mở khóa sẽ bỏ lệnh cấm.
      const { error: authUpdateError } = await admin.auth.admin.updateUserById(profile.user_id, {
        ban_duration: body.is_active ? 'none' : '876000h',
      });
      if (authUpdateError) throw authUpdateError;
      return json({ success: true, is_active: body.is_active });
    }

    return json({ error: 'Thao tác không được hỗ trợ.' }, 400);
  } catch (error) {
    console.error('hdt-admin-users:', error);
    return json({ error: error?.message || 'Lỗi máy chủ không xác định.' }, 400);
  }
});
