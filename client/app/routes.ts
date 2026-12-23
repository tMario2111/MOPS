import { type RouteConfig, index, route } from '@react-router/dev/routes';

export default [
  index('routes/home.tsx'),
  route('register/verify', 'routes/register-verify.tsx'),
  route('login', 'routes/login.tsx'),
  route('forgot-password', 'routes/forgot-password.tsx'),
  route('search', 'routes/search.tsx'),
  route('account', 'routes/account.tsx'),
  route('friends', 'routes/friends.tsx'),
  route('chats', 'routes/chat.tsx'),
  route('privacy', 'routes/privacy.tsx'),
] satisfies RouteConfig;
