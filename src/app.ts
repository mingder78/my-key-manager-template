import Todo from './modules/Todo';
import User from './modules/User';
// Example usage
const user = new Todo(1, 'Sample Todo', 'This is a sample todo item.', false);
console.log(user);

// Example usage
export async function main() {
const newUser = new User(1, 'john_doe');
newUser.addTodo(user);
console.log(newUser.getTodos());
console.log(newUser)
}

main().catch(err => {
  console.error('Demo failed:', err);
  process.exit(1);
});
