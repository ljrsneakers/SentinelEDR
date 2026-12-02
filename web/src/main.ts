// App entry point: install Pinia + Router, wire the API client to the auth
// store (token injection + 401 redirect), then mount. Styles are imported here
// so tokens/base land before any component styles.
import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import { wireAuthClient } from './stores/auth'

import './styles/tokens.css'
import './styles/base.css'

const app = createApp(App)
app.use(createPinia())

// The client's 401 handler needs the router to redirect. Pinia is installed, so
// the store can be instantiated; the router is used for the redirect target.
wireAuthClient(() => {
  // Avoid a redundant navigation if we're already on the login page.
  if (router.currentRoute.value.name !== 'login') {
    router.push({ name: 'login' })
  }
})

app.use(router)
app.mount('#app')
